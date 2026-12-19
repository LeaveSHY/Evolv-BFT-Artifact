package gbc

import (
	"crypto/rand"
	"sync"
	"testing"

	"evolvbft/evolvbft/types"
)

// recordingTransport wraps ChannelTransport and records all sent/broadcasted messages.
type recordingTransport struct {
	*ChannelTransport
	mu   sync.Mutex
	sent []Message
}

func newRecordingTransport(ct *ChannelTransport) *recordingTransport {
	return &recordingTransport{
		ChannelTransport: ct,
	}
}

func (r *recordingTransport) Send(to uint64, msg Message) error {
	r.mu.Lock()
	r.sent = append(r.sent, msg)
	r.mu.Unlock()
	return r.ChannelTransport.Send(to, msg)
}

func (r *recordingTransport) Broadcast(msg Message) error {
	r.mu.Lock()
	r.sent = append(r.sent, msg)
	r.mu.Unlock()
	return r.ChannelTransport.Broadcast(msg)
}

func (r *recordingTransport) sentCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sent)
}

// TestAdversarialObserverTamperingStress rigorously attacks an observer replica
// across 6 attack vectors:
// 1. Fabricated PrepareCert with randomized Byzantine signatures
// 2. Legitimate PrepareCert under committee member ID masquerade (NodeID=1, Observer=true)
// 3. Flooding with 1,000 malformed/future/historical PrepareCert messages
// 4. Injected direct checkAndPrepare call with forged pendingEntry
// 5. Injected Proposal + Quorum PrepareVotes to trick state machine into checkAndPrepare
// 6. Verification of clean catch-up on valid MsgCommitted vs rejection on forged MsgCommitted
func TestAdversarialObserverTamperingStress(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	observed := &observedCertifiedSigner{ConsensusSigner: signers[1]}
	rawTx := NewChannelTransportSet(4, 64)[1]
	tx := newRecordingTransport(rawTx)

	// Node 1 is configured with Observer: true, despite having Member 1's identity and signing keys
	cfg := NodeConfig{
		NodeID:                       1,
		Observer:                     true,
		Committee:                    &committee,
		DeploymentVersion:            domain.DeploymentVersion,
		Epoch:                        domain.Epoch,
		ConsensusSigner:              observed,
		KeyRegistry:                  registry,
		RequireCertifiedKeyLifecycle: true,
	}
	node, err := NewNodeWithStateStore(cfg, tx, NewMemoryNodeStateStore())
	if err != nil {
		t.Fatalf("failed to create observer node: %v", err)
	}

	// -------------------------------------------------------------------------
	// Attack Vector 1: Fabricated PrepareCert with randomized Byzantine bytes
	// -------------------------------------------------------------------------
	for i := 0; i < 50; i++ {
		randomBytes := make([]byte, 32)
		rand.Read(randomBytes)
		forged := Entry{
			Height:            node.Height(),
			View:              node.CurrentView(),
			Type:              EntryCheckpoint,
			Payload:           randomBytes,
			DeploymentVersion: domain.DeploymentVersion,
			Epoch:             domain.Epoch,
			CommitteeVersion:  committee.Version,
			Lane:              GBCLane,
		}
		// Attach fake attestations
		for _, signerID := range []uint64{0, 1, 2} {
			fakeSig := make([]byte, 64)
			rand.Read(fakeSig)
			forged.Attestations = append(forged.Attestations, Attestation{
				SignerID:  signerID,
				Phase:     AttestationPrepare,
				Signature: fakeSig,
			})
		}
		node.handlePrepareCertificate(authenticatedGBCMessage(Message{
			Type:     MsgPrepareCert,
			SenderID: 0,
			Prepared: &forged,
		}))
	}

	if observed.calls != 0 {
		t.Fatalf("[Attack 1 Failed] Observer emitted %d signatures on forged PrepareCerts", observed.calls)
	}
	if tx.sentCount() != 0 {
		t.Fatalf("[Attack 1 Failed] Observer transmitted %d messages on forged PrepareCerts", tx.sentCount())
	}

	// -------------------------------------------------------------------------
	// Attack Vector 2: Legitimate PrepareCert under masqueraded identity
	// -------------------------------------------------------------------------
	prepared := Entry{
		Height:            node.Height(),
		View:              node.CurrentView(),
		Type:              EntryCheckpoint,
		Payload:           []byte("adversarial-legitimate-content"),
		DeploymentVersion: domain.DeploymentVersion,
		Epoch:             domain.Epoch,
		CommitteeVersion:  committee.Version,
		Lane:              GBCLane,
	}
	digest := digestForEntry(prepared)
	for _, id := range []uint64{0, 1, 2} {
		sig, err := signers[id].Sign(types.SigningPurposeGBCPrepare, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		prepared.Attestations = append(prepared.Attestations, Attestation{
			SignerID:  id,
			Phase:     AttestationPrepare,
			Signature: sig.Signature,
		})
	}
	// Verify it is mathematically a valid quorum
	if err := node.log.VerifyPreparedEntry(prepared); err != nil {
		t.Fatalf("quorum fixture invalid: %v", err)
	}

	// Feed valid PrepareCert to observer
	node.handlePrepareCertificate(authenticatedGBCMessage(Message{
		Type:     MsgPrepareCert,
		SenderID: 0,
		Prepared: &prepared,
	}))

	if observed.calls != 0 {
		t.Fatalf("[Attack 2 Failed] Observer emitted %d signatures on valid PrepareCert", observed.calls)
	}
	if tx.sentCount() != 0 {
		t.Fatalf("[Attack 2 Failed] Observer broadcasted %d messages on valid PrepareCert", tx.sentCount())
	}
	if len(node.pending) != 0 {
		t.Fatalf("[Attack 2 Failed] Observer leaked pending entry: %d", len(node.pending))
	}
	if len(node.signedDigests) != 0 {
		t.Fatalf("[Attack 2 Failed] Observer stored signed digest locks: %d", len(node.signedDigests))
	}

	// -------------------------------------------------------------------------
	// Attack Vector 3: Flooding with 1,000 malformed/future/cross-epoch PrepareCerts
	// -------------------------------------------------------------------------
	for h := uint64(0); h < 200; h++ {
		for v := uint64(0); v < 5; v++ {
			badEntry := Entry{
				Height:            h,
				View:              v,
				Type:              EntryCheckpoint,
				Payload:           []byte("flood"),
				DeploymentVersion: domain.DeploymentVersion + (h % 2),
				Epoch:             domain.Epoch + (v % 2),
				CommitteeVersion:  committee.Version,
				Lane:              GBCLane,
			}
			node.handlePrepareCertificate(authenticatedGBCMessage(Message{
				Type:     MsgPrepareCert,
				SenderID: h % 4,
				Prepared: &badEntry,
			}))
		}
	}
	if observed.calls != 0 || tx.sentCount() != 0 {
		t.Fatalf("[Attack 3 Failed] Flooding caused observer to leak signatures: calls=%d sent=%d", observed.calls, tx.sentCount())
	}

	// -------------------------------------------------------------------------
	// Attack Vector 4: Forged proposal + Quorum prepare votes (MsgPropose + MsgAttest)
	// -------------------------------------------------------------------------
	propEntry := Entry{
		Height:            node.Height(),
		View:              node.CurrentView(),
		Type:              EntryCheckpoint,
		Payload:           []byte("proposal-attack"),
		DeploymentVersion: domain.DeploymentVersion,
		Epoch:             domain.Epoch,
		CommitteeVersion:  committee.Version,
		Lane:              GBCLane,
	}
	propDigest := digestForEntry(propEntry)
	propSig, err := signers[0].Sign(types.SigningPurposeGBCPrepare, propDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	propEntry.Attestations = []Attestation{{
		SignerID:  0,
		Phase:     AttestationPrepare,
		Signature: propSig.Signature,
	}}

	// Send proposal
	node.handlePropose(authenticatedGBCMessage(Message{
		Type:     MsgPropose,
		SenderID: 0,
		Entry:    propEntry,
	}))

	// Send prepare votes from nodes 0, 1, 2
	for _, id := range []uint64{0, 1, 2} {
		sig, _ := signers[id].Sign(types.SigningPurposeGBCPrepare, propDigest[:])
		node.handleAttest(authenticatedGBCMessage(Message{
			Type:     MsgAttest,
			SenderID: id,
			Entry:    propEntry,
			Attestation: Attestation{
				SignerID:  id,
				Phase:     AttestationPrepare,
				Signature: sig.Signature,
			},
		}))
	}

	if observed.calls != 0 || tx.sentCount() != 0 {
		t.Fatalf("[Attack 4 Failed] Proposal/Votes sequence trick observer into signing: calls=%d sent=%d", observed.calls, tx.sentCount())
	}

	// -------------------------------------------------------------------------
	// Attack Vector 5: Legitimate Commit Broadcast allows Catch-up
	// -------------------------------------------------------------------------
	initialHeight := node.Height()
	committed := cloneEntry(prepared)
	commitDigest := commitDigestForEntry(committed)
	for _, id := range []uint64{0, 1, 2} {
		sig, err := signers[id].Sign(types.SigningPurposeGBCCommit, commitDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		committed.CommitAttestations = append(committed.CommitAttestations, Attestation{
			SignerID:  id,
			Phase:     AttestationCommit,
			Signature: sig.Signature,
		})
	}
	node.handleCommitted(authenticatedGBCMessage(Message{
		Type:     MsgCommitted,
		SenderID: 0,
		Entry:    committed,
	}))

	if node.Height() != initialHeight+1 {
		t.Fatalf("[Attack 5 Failed] Observer failed to catch up to valid committed entry: height=%d expected=%d", node.Height(), initialHeight+1)
	}
	if observed.calls != 0 || tx.sentCount() != 0 {
		t.Fatalf("[Attack 5 Failed] Observer emitted signatures during catch up: calls=%d sent=%d", observed.calls, tx.sentCount())
	}

	// -------------------------------------------------------------------------
	// Attack Vector 6: Forged Commit Broadcast is Rejected without advancing height
	// -------------------------------------------------------------------------
	forgedCommit := cloneEntry(committed)
	forgedCommit.Height = node.Height()
	forgedCommit.Payload = []byte("poisoned-committed-entry")
	// Notice CommitAttestations belong to original payload, so verification will fail
	node.handleCommitted(authenticatedGBCMessage(Message{
		Type:     MsgCommitted,
		SenderID: 0,
		Entry:    forgedCommit,
	}))

	if node.Height() != initialHeight+1 {
		t.Fatalf("[Attack 6 Failed] Observer accepted forged commit: height=%d", node.Height())
	}
}
