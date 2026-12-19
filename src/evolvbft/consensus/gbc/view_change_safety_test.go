package gbc

import (
	"bytes"
	"crypto/ed25519"
	"reflect"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

// Exercise actual signature verification while keeping transport and durable
// storage deterministic. These fixtures do not certify the production key
// lifecycle or the file system's crash semantics.
func currentCollectorFixture(t *testing.T) (NodeConfig, Entry, map[uint64]ed25519.PrivateKey) {
	t.Helper()
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	privateKeys := make(map[uint64]ed25519.PrivateKey)
	publicKeys := make(map[uint64]ed25519.PublicKey)
	for id := uint64(0); id < 4; id++ {
		seed := bytes.Repeat([]byte{byte(id + 1)}, ed25519.SeedSize)
		privateKeys[id] = ed25519.NewKeyFromSeed(seed)
		publicKeys[id] = privateKeys[id].Public().(ed25519.PublicKey)
	}
	certifiedKeys := make(map[uint64][]byte, len(publicKeys))
	for id, key := range publicKeys {
		certifiedKeys[id] = key
	}
	if err := committee.SetPublicKeys(certifiedKeys); err != nil {
		t.Fatal(err)
	}
	config := NodeConfig{
		NodeID: 3, Committee: &committee, DeploymentVersion: 4, Epoch: 7,
		SignFunc: ed25519SignFunc(privateKeys[3]), VerifyFunc: ed25519VerifyFunc(publicKeys),
	}
	entry := Entry{
		Height: 1, View: 0, Type: EntryQC, Payload: []byte("current-collector-value"),
		DeploymentVersion: config.DeploymentVersion, Epoch: config.Epoch,
		CommitteeVersion: committee.Version, Lane: GBCLane,
	}
	digest := digestForEntry(entry)
	entry.Attestations = []Attestation{{SignerID: 1, Phase: AttestationPrepare,
		Signature: ed25519.Sign(privateKeys[1], digest[:])}}
	return config, entry, privateKeys
}

func currentCollectorVote(entry Entry, id uint64, phase AttestationPhase, key ed25519.PrivateKey) Message {
	digest := digestForEntry(entry)
	typ := MsgAttest
	if phase == AttestationCommit {
		digest = commitDigestForEntry(entry)
		typ = MsgCommitVote
	}
	return authenticatedGBCMessage(Message{Type: typ, SenderID: id, Entry: entry,
		Attestation: Attestation{SignerID: id, Phase: phase, Signature: ed25519.Sign(key, digest[:])}})
}

func TestCurrentCollectorUsesProposalOrphansAndOwnSignature(t *testing.T) {
	config, entry, keys := currentCollectorFixture(t)
	node := NewNode(config, NewChannelTransportSet(4, 64)[3])
	orphan := currentCollectorVote(entry, 2, AttestationPrepare, keys[2])
	node.handleAttest(orphan)
	// Orphans have no value context yet. A bad signature may be retained as
	// a candidate, but it must never count toward the eventual quorum.
	bad := currentCollectorVote(entry, 0, AttestationPrepare, keys[0])
	bad.Attestation.Signature[0] ^= 1
	node.handleAttest(bad)
	// The local authorized signature replaces a poisoned orphan with the
	// same identity, after the proposal and other valid orphans are loaded.
	poisonedOwn := currentCollectorVote(entry, 3, AttestationPrepare, keys[3])
	poisonedOwn.Attestation.Signature[0] ^= 1
	node.handleAttest(poisonedOwn)
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: entry}))
	pe, ok := node.pending[entry.Height]
	if !ok || !pe.prepared {
		t.Fatal("non-proposer did not prepare from proposal, orphan, and local signature")
	}
	if len(pe.attestations) != 3 || len(node.orphanAttestations) != 0 {
		t.Fatal("invalid or duplicate orphan affected the current prepared quorum")
	}
	if _, badCounted := pe.attestations[0]; badCounted {
		t.Fatal("invalid orphan counted toward the prepared quorum")
	}
	if !bytes.Equal(pe.attestations[1].Signature, entry.Attestations[0].Signature) ||
		!bytes.Equal(pe.attestations[2].Signature, orphan.Attestation.Signature) {
		t.Fatal("collector replaced original valid signature bytes")
	}
	digest := digestForEntry(entry)
	if !ed25519.Verify(keys[3].Public().(ed25519.PublicKey), digest[:], pe.attestations[3].Signature) {
		t.Fatal("local authorized signature was not installed")
	}
	if err := node.log.VerifyPreparedEntry(pe.entry); err != nil {
		t.Fatalf("prepared certificate is not valid: %v", err)
	}
	// Duplicate input cannot enlarge the quorum or replace its original share.
	node.handleAttest(orphan)
	if len(pe.attestations) != 3 || !bytes.Equal(pe.attestations[2].Signature, orphan.Attestation.Signature) {
		t.Fatal("duplicate attestation changed current certificate material")
	}
	for _, id := range []uint64{1, 2} {
		node.handleCommitVote(currentCollectorVote(entry, id, AttestationCommit, keys[id]))
	}
	committed, ok := node.log.Retrieve(entry.Height)
	if !ok || node.Height() != 2 || !bytes.Equal(committed.Payload, entry.Payload) {
		t.Fatal("valid non-proposer collection path did not commit the original value")
	}
}

func TestCurrentCollectorRestartRestoresPreparedWithoutVolatileShares(t *testing.T) {
	config, entry, keys := currentCollectorFixture(t)
	store := NewMemoryNodeStateStore()
	first, err := NewNodeWithStateStore(config, NewChannelTransportSet(4, 64)[3], store)
	if err != nil {
		t.Fatal(err)
	}
	first.handleAttest(currentCollectorVote(entry, 2, AttestationPrepare, keys[2]))
	first.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: entry}))
	if first.highestPrepared == nil {
		t.Fatal("fixture never established durable prepared evidence")
	}
	prepared := cloneEntry(*first.highestPrepared)
	restarted, err := NewNodeWithStateStore(config, NewChannelTransportSet(4, 64)[3], store)
	if err != nil {
		t.Fatal(err)
	}
	if len(restarted.pending) != 0 || len(restarted.orphanAttestations) != 0 {
		t.Fatal("restart resurrected volatile collector material")
	}
	if restarted.highestPrepared == nil || digestForEntry(*restarted.highestPrepared) != digestForEntry(prepared) {
		t.Fatal("restart lost the durable prepared certificate")
	}
	for _, id := range []uint64{1, 2} {
		restarted.handleCommitVote(currentCollectorVote(entry, id, AttestationCommit, keys[id]))
	}
	if restarted.Height() != 1 {
		t.Fatal("commit votes used historical material without a current pending context")
	}
	// A valid retransmitted certificate rebuilds the current context; the
	// sender is a committee member different from the original proposer.
	restarted.handlePrepareCertificate(authenticatedGBCMessage(Message{
		Type: MsgPrepareCert, SenderID: 2, Prepared: &prepared,
	}))
	pe, ok := restarted.pending[entry.Height]
	if !ok || !pe.prepared {
		t.Fatal("valid retransmitted certificate did not rebuild current prepared context")
	}
	for _, id := range []uint64{1, 2} {
		restarted.handleCommitVote(currentCollectorVote(entry, id, AttestationCommit, keys[id]))
	}
	committed, ok := restarted.log.Retrieve(entry.Height)
	if !ok || restarted.Height() != 2 || !bytes.Equal(committed.Payload, entry.Payload) {
		t.Fatal("recovered collector did not commit after receiving fresh valid material")
	}
}

func TestExpiredViewTimerCannotWriteCurrentTimeout(t *testing.T) {
	mutations := map[string]func(*Node){
		"view":               func(n *Node) { n.currentView++ },
		"deployment":         func(n *Node) { n.config.DeploymentVersion++ },
		"epoch":              func(n *Node) { n.config.Epoch++ },
		"committee":          func(n *Node) { n.config.Committee.Version++ },
		"same-context-rearm": func(n *Node) { n.resetViewTimerLocked() },
		"timer-disabled": func(n *Node) {
			n.config.ViewChangeTimeout = 0
			n.resetViewTimerLocked()
		},
		"shutdown": func(n *Node) { close(n.stopCh) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
			if err != nil {
				t.Fatal(err)
			}
			store := NewMemoryNodeStateStore()
			node, err := NewNodeWithStateStore(NodeConfig{
				NodeID: 0, Committee: &committee, Epoch: 7, ViewChangeTimeout: time.Hour,
			}, NewChannelTransportSet(4, 64)[0], store)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if node.viewTimer != nil {
					node.viewTimer.Stop()
				}
			})
			node.mu.Lock()
			node.resetViewTimerLocked()
			old := node.viewTimerToken
			mutate(node)
			before := node.snapshotStateLocked()
			node.mu.Unlock()
			durableBefore, err := store.Load()
			if err != nil {
				t.Fatal(err)
			}
			node.emitTimeoutVoteForTimer(old)
			node.mu.Lock()
			after := node.snapshotStateLocked()
			node.mu.Unlock()
			durableAfter, err := store.Load()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(durableBefore, durableAfter) {
				t.Fatal("expired callback changed live or durable voting state")
			}
		})
	}
}

func TestExpiredViewTimerCannotTimeoutNextHeight(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 0, Committee: &committee, ViewChangeTimeout: time.Hour,
	}, NewChannelTransportSet(4, 64)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if node.viewTimer != nil {
			node.viewTimer.Stop()
		}
	})
	node.mu.Lock()
	node.resetViewTimerLocked()
	old := node.viewTimerToken
	node.mu.Unlock()
	entry := preparedEntryForTest(t, committee, 0, "committed-before-old-timer-lock", 0, 1, 2)
	commitDigest := commitDigestForEntry(entry)
	for _, signer := range []uint64{0, 1, 2} {
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{
			SignerID: signer, Phase: AttestationCommit, Signature: pseudoSignature(signer, commitDigest),
		})
	}
	node.handleCommitted(authenticatedGBCMessage(Message{Type: MsgCommitted, SenderID: 1, Entry: entry}))
	if node.Height() != 2 {
		t.Fatal("valid certificate failed to advance the metadata height")
	}
	before, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	node.emitTimeoutVoteForTimer(old)
	after, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) || node.ViewChangeFrozen() {
		t.Fatal("previous-height callback fenced or wrote the next height")
	}
	node.emitTimeoutVoteForTimer(node.viewTimerToken)
	current, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if current == nil || len(current.TimeoutVotes) != 1 || current.TimeoutVotes[0].Height != 2 {
		t.Fatal("new-height callback failed to persist its own timeout")
	}
}

func TestCurrentViewTimerPersistsExactTimeoutContext(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 0, Committee: &committee, Epoch: 7, ViewChangeTimeout: time.Hour,
	}, NewChannelTransportSet(4, 64)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if node.viewTimer != nil {
			node.viewTimer.Stop()
		}
	})
	node.mu.Lock()
	node.resetViewTimerLocked()
	token := node.viewTimerToken
	node.mu.Unlock()
	node.emitTimeoutVoteForTimer(token)
	state, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if state == nil || len(state.TimeoutVotes) != 1 || !node.ViewChangeFrozen() {
		t.Fatal("current callback did not durably fence its timeout")
	}
	vote := state.TimeoutVotes[0]
	if vote.View != token.view || vote.Height != token.metadataHeight ||
		vote.Epoch != token.domain.Epoch || vote.ConfigID != token.domain.ConfigID || vote.SignatureHex == "" {
		t.Fatalf("current callback persisted a different or unsigned context: %+v", vote)
	}
}

func newViewMessageForTest(tc *types.TimeoutCertificate, prepared *Entry) Message {
	return Message{
		Type:                    MsgNewView,
		SenderID:                0,
		RemotePeerID:            0,
		RemotePeerAuthenticated: true,
		TimeoutCert:             tc,
		Prepared:                prepared,
	}
}

func preparedEntryForTest(t *testing.T, committee GBCCommitteeConfig, view uint64, payload string, signers ...uint64) Entry {
	t.Helper()
	entry := Entry{
		Height:           1,
		View:             view,
		Type:             EntryPolicyUpdate,
		Payload:          []byte(payload),
		CommitteeVersion: committee.Version,
		Lane:             GBCLane,
	}
	digest := digestForEntry(entry)
	for _, signerID := range signers {
		entry.Attestations = append(entry.Attestations, Attestation{
			SignerID:  signerID,
			Phase:     AttestationPrepare,
			Signature: pseudoSignature(signerID, digest),
		})
	}
	return entry
}

func timeoutCertificateForTest(t *testing.T, committee GBCCommitteeConfig, metadataHeight, epoch, view uint64, prepared *Entry, voters ...uint64) *types.TimeoutCertificate {
	t.Helper()
	tc := &types.TimeoutCertificate{
		MetadataHeight: metadataHeight,
		View:           view,
		Epoch:          epoch,
		ConfigID:       committee.Version,
		Lane:           GBCLane,
		Signatures:     make(map[uint64][]byte, len(voters)),
		TimeoutVotes:   make(map[uint64]types.TimeoutVote, len(voters)),
		NumVoters:      len(voters),
	}
	for index, voterID := range voters {
		vote := types.TimeoutVote{MetadataHeight: metadataHeight, View: view, Epoch: epoch, ConfigID: committee.Version, Lane: GBCLane, VoterID: voterID}
		// One honest report is sufficient for the TC quorum to carry the lock:
		// any prepare/commit quorum intersects the timeout quorum in an honest
		// member, while conflicting prepare certificates at the same view are
		// prevented by the durable no-double-prepare rule.
		if prepared != nil && index == 0 {
			digest := digestForEntry(*prepared)
			vote.PreparedHeight = prepared.Height
			vote.PreparedView = prepared.View
			vote.PreparedDigest = append([]byte(nil), digest[:]...)
		}
		vote.Signature = testTimeoutSignature(&vote)
		tc.Signatures[voterID] = append([]byte(nil), vote.Signature...)
		tc.TimeoutVotes[voterID] = vote
	}
	return tc
}

func TestNewViewRequiresSignedHighestPreparedEvidence(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	prepared := preparedEntryForTest(t, committee, 0, "locked-value", 0, 1, 2)
	tc := timeoutCertificateForTest(t, committee, 1, 7, 0, &prepared, 0, 1, 2)
	transports := NewChannelTransportSet(4, 64)
	node := NewNode(NodeConfig{NodeID: 0, Committee: &committee, Epoch: 7}, transports[0])

	tampered := cloneEntry(prepared)
	tampered.Payload = []byte("attacker-substitution")
	node.handleNewView(newViewMessageForTest(tc, &tampered))
	if node.CurrentView() != 0 {
		t.Fatal("tampered prepared value advanced the GBC view")
	}

	node.handleNewView(newViewMessageForTest(tc, &prepared))
	if node.CurrentView() != 1 {
		t.Fatalf("valid TC/prepared evidence did not advance view: %d", node.CurrentView())
	}
	if node.highestPrepared == nil || !bytes.Equal(node.highestPrepared.Payload, prepared.Payload) {
		t.Fatal("new view did not preserve the highest prepared value")
	}
}

func TestLaggingNodeAdoptsPrepareCertificateAndCommits(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transports := NewChannelTransportSet(4, 64)
	// Node 3 intentionally never receives the original proposal.  It only
	// receives a quorum-certified PrepareCert and must still enter the commit
	// phase without signing a second value at this height/view.
	node := NewNode(NodeConfig{NodeID: 3, Committee: &committee}, transports[3])
	prepared := preparedEntryForTest(t, committee, 0, "late-proposal", 0, 1, 2)
	node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))

	node.mu.Lock()
	pe, ok := node.pending[prepared.Height]
	preparedLocally := ok && pe.prepared
	prepareLocked := node.signedDigests[voteRecordKey{Height: prepared.Height, View: prepared.View, Phase: AttestationPrepare}]
	node.mu.Unlock()
	if !preparedLocally {
		t.Fatal("lagging node did not reconstruct a pending prepared value")
	}
	if prepareLocked != digestForEntry(prepared) {
		t.Fatal("lagging node did not persist its prepare lock before voting commit")
	}

	commitDigest := commitDigestForEntry(prepared)
	for _, voterID := range []uint64{0, 1} {
		vote := Attestation{SignerID: voterID, Phase: AttestationCommit, Signature: pseudoSignature(voterID, commitDigest)}
		node.handleCommitVote(authenticatedGBCMessage(Message{
			Type:        MsgCommitVote,
			SenderID:    voterID,
			Entry:       Entry{Height: prepared.Height, View: prepared.View, CommitteeVersion: prepared.CommitteeVersion, Lane: prepared.Lane},
			Attestation: vote,
		}))
	}
	if node.Height() != prepared.Height+1 {
		t.Fatalf("prepare certificate plus commit quorum did not commit: next height=%d", node.Height())
	}

	// The durable prepare lock also rejects a conflicting late proposal from
	// the same view, so the certificate cannot be used to bypass single-value
	// voting.
	conflict := Entry{Height: prepared.Height, View: prepared.View, Type: prepared.Type, Payload: []byte("conflict"), CommitteeVersion: prepared.CommitteeVersion, Lane: prepared.Lane}
	conflictDigest := digestForEntry(conflict)
	conflict.Attestations = []Attestation{{SignerID: 1, Phase: AttestationPrepare, Signature: pseudoSignature(1, conflictDigest)}}
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: conflict}))
	if entry, ok := node.Log().Retrieve(prepared.Height); !ok || !bytes.Equal(entry.Payload, prepared.Payload) {
		t.Fatal("conflicting late proposal changed the committed value")
	}
}

func TestDurableViewRequiresAndRestoresTimeoutCertificate(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	prepared := preparedEntryForTest(t, committee, 0, "durable-lock", 0, 1, 2)
	tc := timeoutCertificateForTest(t, committee, 1, 11, 0, &prepared, 0, 1, 2)
	store := NewMemoryNodeStateStore()
	firstTransports := NewChannelTransportSet(4, 64)
	first, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee, Epoch: 11}, firstTransports[0], store)
	if err != nil {
		t.Fatalf("new durable node: %v", err)
	}
	first.handleNewView(newViewMessageForTest(tc, &prepared))
	if first.CurrentView() != 1 {
		t.Fatal("durable node did not install certified view")
	}

	restartTransports := NewChannelTransportSet(4, 64)
	restarted, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee, Epoch: 11}, restartTransports[0], store)
	if err != nil {
		t.Fatalf("restart rejected valid durable TC: %v", err)
	}
	if restarted.CurrentView() != 1 || restarted.highestPrepared == nil || !bytes.Equal(restarted.highestPrepared.Payload, prepared.Payload) {
		t.Fatal("restart lost the certified view or prepared lock")
	}
	if restarted.highestTC == nil || restarted.highestTC.MetadataHeight != restarted.Height() {
		t.Fatal("restart lost the metadata-height binding of the durable TC")
	}

	state, err := store.Load()
	if err != nil {
		t.Fatalf("load durable state: %v", err)
	}
	state.HighestTimeoutCertificate.MetadataHeight++
	if err := store.Save(*state); err != nil {
		t.Fatalf("write wrong-height durable TC: %v", err)
	}
	wrongHeightTransports := NewChannelTransportSet(4, 64)
	if _, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee, Epoch: 11}, wrongHeightTransports[0], store); err == nil {
		t.Fatal("restart accepted a timeout certificate for another metadata height")
	}
	state.HighestTimeoutCertificate.MetadataHeight--
	state.HighestTimeoutCertificate = nil
	if err := store.Save(*state); err != nil {
		t.Fatalf("write malformed durable state: %v", err)
	}
	invalidTransports := NewChannelTransportSet(4, 64)
	if _, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee, Epoch: 11}, invalidTransports[0], store); err == nil {
		t.Fatal("restart accepted a non-genesis view without its timeout certificate")
	}
}

func TestPreviousHeightTimeoutCertificateCannotAdvanceNewHeight(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	node := NewNode(NodeConfig{NodeID: 0, Committee: &committee, Epoch: 17}, NewChannelTransportSet(4, 64)[0])
	oldTC := timeoutCertificateForTest(t, committee, 1, 17, 0, nil, 0, 1, 2)

	committed := preparedEntryForTest(t, committee, 0, "height-one", 0, 1, 2)
	commitDigest := commitDigestForEntry(committed)
	for _, signerID := range []uint64{0, 1, 2} {
		committed.CommitAttestations = append(committed.CommitAttestations, Attestation{
			SignerID:  signerID,
			Phase:     AttestationCommit,
			Signature: pseudoSignature(signerID, commitDigest),
		})
	}
	if err := node.log.PublishCommitted(committed); err != nil {
		t.Fatalf("advance test log: %v", err)
	}
	if node.Height() != 2 {
		t.Fatalf("test log did not advance to height 2: %d", node.Height())
	}

	node.handleNewView(newViewMessageForTest(oldTC, nil))
	if node.CurrentView() != 0 {
		t.Fatal("previous-height TC advanced the new metadata height")
	}

	currentTC := timeoutCertificateForTest(t, committee, 2, 17, 0, nil, 0, 1, 2)
	node.handleNewView(newViewMessageForTest(currentTC, nil))
	if node.CurrentView() != 1 {
		t.Fatal("current-height TC was rejected after stale-TC replay")
	}
}

func TestTimeoutVoteFreezesNewOldViewPrepareVotes(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transports := NewChannelTransportSet(4, 64)
	node := NewNode(NodeConfig{NodeID: 0, Committee: &committee}, transports[0])
	proposal := Entry{Height: 1, View: 0, Type: EntryPolicyUpdate, Payload: []byte("late-prepare"), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(proposal)
	proposal.Attestations = []Attestation{{SignerID: 1, Phase: AttestationPrepare, Signature: pseudoSignature(1, digest)}}
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: proposal}))
	if node.pending[1] == nil || len(node.pending[1].attestations) != 2 {
		t.Fatal("test setup did not create a sub-quorum pending proposal")
	}

	node.emitTimeoutVote()
	lateVote := Attestation{SignerID: 2, Phase: AttestationPrepare, Signature: pseudoSignature(2, digest)}
	node.handleAttest(authenticatedGBCMessage(Message{Type: MsgAttest, SenderID: 2, Entry: Entry{Height: 1, View: 0, CommitteeVersion: committee.Version, Lane: GBCLane}, Attestation: lateVote}))
	if node.highestPrepared != nil || len(node.pending[1].attestations) != 2 {
		t.Fatal("node accepted a new old-view prepare vote after publishing its timeout report")
	}
}

func TestTimeoutFreezeSurvivesRestartBeforeAnyNewView(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	store := NewMemoryNodeStateStore()
	transports := NewChannelTransportSet(4, 64)
	node, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, transports[0], store)
	if err != nil {
		t.Fatalf("create durable node: %v", err)
	}
	proposal := Entry{Height: 1, View: 0, Type: EntryPolicyUpdate, Payload: []byte("crash-before-new-view"), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(proposal)
	proposal.Attestations = []Attestation{{SignerID: 1, Phase: AttestationPrepare, Signature: pseudoSignature(1, digest)}}
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: proposal}))
	if node.pending[1] == nil {
		t.Fatal("expected a pending proposal before timeout")
	}
	node.emitTimeoutVote()
	if !node.ViewChangeFrozen() {
		t.Fatal("timeout did not install the local freeze barrier")
	}
	state, err := store.Load()
	if err != nil || state == nil || len(state.TimeoutVotes) != 1 {
		t.Fatalf("timeout barrier was not durably recorded: state=%+v err=%v", state, err)
	}

	restarted, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, transports[0], store)
	if err != nil {
		t.Fatalf("restart durable node: %v", err)
	}
	if !restarted.ViewChangeFrozen() {
		t.Fatal("restart silently cleared the timeout freeze barrier")
	}
	latePrepared := preparedEntryForTest(t, committee, 0, "late-old-view", 0, 1, 2)
	restarted.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 1, Prepared: &latePrepared}))
	if _, exists := restarted.pending[1]; exists || restarted.highestPrepared != nil {
		t.Fatal("restarted node accepted an old-view prepare after timeout")
	}
}

func TestNewViewCannotEraseLocalPreparedLock(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	node := NewNode(NodeConfig{NodeID: 0, Committee: &committee}, NewChannelTransportSet(4, 64)[0])
	prepared := preparedEntryForTest(t, committee, 0, "durable-lock", 0, 1, 2)
	node.highestPrepared = &prepared
	node.preparedEvidence[digestForEntry(prepared)] = prepared
	tc := timeoutCertificateForTest(t, committee, 0, 19, 0, nil, 0, 1, 2)
	node.handleNewView(newViewMessageForTest(tc, nil))
	if node.CurrentView() != 0 {
		t.Fatalf("accepted a NewView that erased the local prepared lock; view=%d", node.CurrentView())
	}
	if node.highestPrepared == nil || !bytes.Equal(node.highestPrepared.Payload, prepared.Payload) {
		t.Fatal("local prepared lock was modified after rejecting the conflicting NewView")
	}
}

func TestConsecutiveNewViewsMonotonicallyReprepareSameLogicalValue(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	node := NewNode(NodeConfig{NodeID: 0, Committee: &committee, Epoch: 23}, NewChannelTransportSet(4, 64)[0])

	preparedView0 := preparedEntryForTest(t, committee, 0, "same-logical-value", 0, 1, 2)
	tcView0 := timeoutCertificateForTest(t, committee, 1, 23, 0, &preparedView0, 0, 1, 2)
	node.handleNewView(newViewMessageForTest(tcView0, &preparedView0))
	if node.CurrentView() != 1 {
		t.Fatalf("first certified view change was rejected: view=%d", node.CurrentView())
	}

	// This replica times out before it learns the re-prepared certificate, so
	// its durable timeout claim still names X@0. Other replicas can legitimately
	// prepare the same logical value X in view 1. The next TC must be allowed to
	// upgrade the local lock from X@0 to X@1; treating the view number as part of
	// the logical value would permanently strand this correct replica.
	node.emitTimeoutVote()
	preparedView1 := preparedEntryForTest(t, committee, 1, "same-logical-value", 0, 1, 2)
	tcView1 := timeoutCertificateForTest(t, committee, 1, 23, 1, &preparedView1, 0, 1, 2)
	node.handleNewView(newViewMessageForTest(tcView1, &preparedView1))
	if node.CurrentView() != 2 {
		t.Fatalf("same logical value was not carried through a second view change: view=%d", node.CurrentView())
	}
	if node.highestPrepared == nil || node.highestPrepared.View != 1 || !bytes.Equal(node.highestPrepared.Payload, preparedView1.Payload) {
		t.Fatal("second NewView did not monotonically adopt the higher-view prepared certificate")
	}

	// A certificate for an older prepared view may not downgrade a newer lock,
	// even if the payload is byte-identical.
	staleTC := timeoutCertificateForTest(t, committee, 1, 23, 2, &preparedView0, 0, 1, 2)
	node.handleNewView(newViewMessageForTest(staleTC, &preparedView0))
	if node.CurrentView() != 2 || node.highestPrepared == nil || node.highestPrepared.View != 1 {
		t.Fatal("NewView downgraded a higher-view prepared lock")
	}
}

func TestByzantineEquivocationCarriesPreparedValueAcrossView(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transports := NewChannelTransportSet(4, 512)
	nodes := make(map[uint64]*Node)
	for _, id := range []uint64{0, 2, 3} {
		nodes[id] = NewNode(NodeConfig{NodeID: id, Committee: &committee}, transports[id])
		nodes[id].Start()
	}
	defer func() {
		for _, node := range nodes {
			node.Stop()
		}
	}()

	proposal := func(payload string) Entry {
		entry := Entry{Height: 1, View: 0, Type: EntryPolicyUpdate, Payload: []byte(payload), CommitteeVersion: committee.Version, Lane: GBCLane}
		digest := digestForEntry(entry)
		entry.Attestations = []Attestation{{SignerID: 1, Phase: AttestationPrepare, Signature: pseudoSignature(1, digest)}}
		return entry
	}
	// Byzantine proposer 1 equivocates. A reaches only node 0, while B reaches
	// nodes 2 and 3; together with the proposer's vote, B becomes prepared but
	// cannot obtain a commit quorum because proposer 1 is then silent.
	if err := transports[1].Send(0, Message{Type: MsgPropose, SenderID: 1, Entry: proposal("A")}); err != nil {
		t.Fatalf("send A: %v", err)
	}
	for _, id := range []uint64{2, 3} {
		if err := transports[1].Send(id, Message{Type: MsgPropose, SenderID: 1, Entry: proposal("B")}); err != nil {
			t.Fatalf("send B to %d: %v", id, err)
		}
	}
	if !waitFor(t, time.Second, func() bool {
		for _, id := range []uint64{2, 3} {
			nodes[id].mu.Lock()
			prepared := nodes[id].highestPrepared != nil
			nodes[id].mu.Unlock()
			if !prepared {
				return false
			}
		}
		return true
	}) {
		t.Fatal("equivocated value B did not form the expected prepare certificate")
	}
	if nodes[0].Height() != 1 || nodes[2].Height() != 1 || nodes[3].Height() != 1 {
		t.Fatal("a prepare certificate was incorrectly treated as a commit")
	}

	for _, id := range []uint64{0, 2, 3} {
		nodes[id].emitTimeoutVote()
	}
	if !waitFor(t, 3*time.Second, func() bool {
		for _, id := range []uint64{0, 2, 3} {
			entry, ok := nodes[id].Log().Retrieve(1)
			if !ok || !bytes.Equal(entry.Payload, []byte("B")) {
				return false
			}
		}
		return true
	}) {
		for id, node := range nodes {
			t.Logf("node %d view=%d height=%d", id, node.CurrentView(), node.Height())
		}
		t.Fatal("safe view change did not repropose and commit the highest prepared value B")
	}
	for _, node := range nodes {
		entry, _ := node.Log().Retrieve(1)
		if bytes.Equal(entry.Payload, []byte("A")) {
			t.Fatal("conflicting unprepared value A entered the committed prefix")
		}
	}
}
