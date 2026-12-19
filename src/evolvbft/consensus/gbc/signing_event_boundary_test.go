package gbc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// Count the actual certified signing entry without replacing its algorithm.
type observedCertifiedSigner struct {
	ebcrypto.ConsensusSigner
	calls      int
	beforeSign func(types.SigningPurpose, []byte)
}

func (s *observedCertifiedSigner) Sign(purpose types.SigningPurpose, payload []byte) (types.DomainSignature, error) {
	s.calls++
	if s.beforeSign != nil {
		s.beforeSign(purpose, append([]byte(nil), payload...))
	}
	return s.ConsensusSigner.Sign(purpose, payload)
}

func signingBoundaryNode(t *testing.T) (*Node, *FileNodeStateStore, NodeConfig, *observedCertifiedSigner, map[uint64]ebcrypto.ConsensusSigner, string) {
	return signingBoundaryNodeForIdentity(t, 1)
}

func signingBoundaryNodeForIdentity(t *testing.T, identity uint64) (*Node, *FileNodeStateStore, NodeConfig, *observedCertifiedSigner, map[uint64]ebcrypto.ConsensusSigner, string) {
	t.Helper()
	committee, domain, registry, signers := secureGBCFixture(t)
	observed := &observedCertifiedSigner{ConsensusSigner: signers[identity]}
	path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := NodeConfig{
		NodeID: identity, Committee: &committee, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
		ConsensusSigner: observed, KeyRegistry: registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: CommitteeRotationStateSyncAuthorityProviderFunc(func(CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
			return types.StateSyncAuthorityContextV2{}, errors.New("rotation authority is outside this checkpoint fixture")
		}),
	}
	node, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[identity], store)
	if err != nil {
		t.Fatal(err)
	}
	// Each subsequent Save reaches the existing post-durable compaction hook.
	store.checkpointInterval = 1
	return node, store, cfg, observed, signers, path
}

// Observe the durable file at the actual Sign call, before the production
// signer performs its cryptographic operation. No authorization label is
// supplied to the observer. It derives the required lock from the bytes
// passed by each real caller and independently reads the persisted snapshot.
func TestNativeAttestationCallsReadExactPriorDurableReservation(t *testing.T) {
	for _, caller := range []string{"local-proposal", "received-proposal", "local-prepare-quorum", "received-prepare-certificate"} {
		t.Run(caller, func(t *testing.T) {
			identity := uint64(1)
			if caller == "received-proposal" {
				identity = 2
			}
			node, store, cfg, observed, signers, _ := signingBoundaryNodeForIdentity(t, identity)
			entry := Entry{
				Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint,
				Payload: []byte("native-call-origin"), DeploymentVersion: cfg.DeploymentVersion,
				Epoch: cfg.Epoch, CommitteeVersion: committeeVersion(cfg), Lane: committeeLane(cfg),
			}
			var phases []types.SigningPurpose
			observed.beforeSign = func(purpose types.SigningPurpose, payload []byte) {
				saved, err := store.Load()
				if err != nil || saved == nil {
					t.Fatalf("actual signer call has no readable durable state: %v", err)
				}
				phase := AttestationPrepare
				expected := digestForEntry(entry)
				if purpose == types.SigningPurposeGBCCommit {
					phase = AttestationCommit
					expected = commitDigestForEntry(entry)
				} else if purpose != types.SigningPurposeGBCPrepare {
					t.Fatalf("unexpected vote signing purpose: %s", purpose)
				}
				if !bytes.Equal(payload, expected[:]) {
					t.Fatalf("actual signer input differs from the selected entry digest for %s", purpose)
				}
				found := false
				for _, lock := range saved.SignedEntries {
					if lock.Height == entry.Height && lock.View == entry.View && lock.Phase == phase {
						found = lock.DigestHex == hex.EncodeToString(payload)
					}
				}
				if !found {
					t.Fatalf("actual %s call preceded its exact durable reservation", purpose)
				}
				if phase == AttestationCommit {
					if saved.HighestPrepared == nil || digestForEntry(*saved.HighestPrepared) != digestForEntry(entry) {
						t.Fatal("commit caller lacks matching durable highest-prepared evidence")
					}
					if err := node.log.VerifyPreparedEntry(*saved.HighestPrepared); err != nil {
						t.Fatalf("serialized highest-prepared entry lacks its valid prepare certificate: %v", err)
					}
				}
				phases = append(phases, purpose)
			}
			prepareAttestation := func(actor uint64) Attestation {
				digest := digestForEntry(entry)
				signature, err := signers[actor].Sign(types.SigningPurposeGBCPrepare, digest[:])
				if err != nil {
					t.Fatal(err)
				}
				return Attestation{SignerID: actor, Phase: AttestationPrepare, Signature: signature.Signature}
			}
			switch caller {
			case "local-proposal", "local-prepare-quorum":
				if _, _, err := node.propose(entry.Type, entry.Payload); err != nil {
					t.Fatal(err)
				}
				if caller == "local-prepare-quorum" {
					for _, actor := range []uint64{0, 2} {
						node.handleAttest(authenticatedGBCMessage(Message{
							Type: MsgAttest, SenderID: actor, Entry: entry, Attestation: prepareAttestation(actor),
						}))
					}
				}
			case "received-proposal":
				entry.Attestations = []Attestation{prepareAttestation(1)}
				node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: entry}))
			case "received-prepare-certificate":
				for _, actor := range []uint64{0, 1, 2} {
					entry.Attestations = append(entry.Attestations, prepareAttestation(actor))
				}
				node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &entry}))
			}
			want := 1
			if caller == "local-prepare-quorum" {
				want = 2
			}
			if observed.calls != want || len(phases) != want {
				t.Fatalf("caller did not produce its legal signature witness: calls=%d phases=%v", observed.calls, phases)
			}
			last := AttestationPrepare
			if caller == "local-prepare-quorum" || caller == "received-prepare-certificate" {
				last = AttestationCommit
			}
			pe := node.pending[entry.Height]
			if pe == nil {
				t.Fatal("legal signature witness has no real current pending entry")
			}
			attestation := pe.attestations[identity]
			if last == AttestationCommit {
				attestation = pe.commitAttestations[identity]
			}
			payload := digestForEntry(entry)
			purpose := types.SigningPurposeGBCPrepare
			if last == AttestationCommit {
				payload = commitDigestForEntry(entry)
				purpose = types.SigningPurposeGBCCommit
			}
			preimage, err := types.DomainSigningBytes(gbcSigningDomain(cfg), purpose, payload[:])
			if err != nil || !ed25519.Verify(observed.PublicKey(), preimage, attestation.Signature) {
				t.Fatalf("native call did not yield a signature over its actual key and input: %v", err)
			}
		})
	}
}

func TestNativeRawSignatureRemainsObservableWhenReservationIsBypassed(t *testing.T) {
	node, store, cfg, observed, _, _ := signingBoundaryNode(t)
	entry := Entry{
		Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint,
		Payload: []byte("deliberate-reservation-bypass"), DeploymentVersion: cfg.DeploymentVersion,
		Epoch: cfg.Epoch, CommitteeVersion: committeeVersion(cfg), Lane: committeeLane(cfg),
	}
	digest := digestForEntry(entry)
	signature, err := node.signAttestation(AttestationPrepare, digest)
	if err != nil || observed.calls != 1 {
		t.Fatalf("negative control failed to observe its raw signing call: calls=%d error=%v", observed.calls, err)
	}
	saved, err := store.Load()
	if err != nil || saved == nil || len(saved.SignedEntries) != 0 {
		t.Fatalf("negative control unexpectedly created a durable reservation: state=%+v error=%v", saved, err)
	}
	preimage, err := types.DomainSigningBytes(gbcSigningDomain(cfg), types.SigningPurposeGBCPrepare, digest[:])
	if err != nil || !ed25519.Verify(observed.PublicKey(), preimage, signature) {
		t.Fatal("negative control has no real generated signature")
	}
}

func TestNativeRestartReconstructsHighestPreparedWithoutRestoringVolatileCache(t *testing.T) {
	node, store, cfg, _, signers, path := signingBoundaryNode(t)
	prepared := Entry{
		Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint,
		Payload: []byte("persisted-highest"), DeploymentVersion: cfg.DeploymentVersion,
		Epoch: cfg.Epoch, CommitteeVersion: committeeVersion(cfg), Lane: committeeLane(cfg),
	}
	digest := digestForEntry(prepared)
	for _, actor := range []uint64{0, 1, 2} {
		signature, err := signers[actor].Sign(types.SigningPurposeGBCPrepare, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		prepared.Attestations = append(prepared.Attestations,
			Attestation{SignerID: actor, Phase: AttestationPrepare, Signature: signature.Signature})
	}
	volatile := prepared
	volatile.Payload = []byte("old-volatile-only-certificate")
	node.preparedEvidence[digestForEntry(volatile)] = volatile
	node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
	if len(node.preparedEvidence) != 2 {
		t.Fatal("test did not retain a distinct volatile certificate before restart")
	}
	state, err := store.Load()
	if err != nil || state == nil || state.HighestPrepared == nil {
		t.Fatalf("test lacks its actual saved highest-prepared state: %v", err)
	}
	reopened, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[1], reopened)
	if err != nil {
		t.Fatal(err)
	}
	if len(restarted.preparedEvidence) != 1 || digestForEntry(restarted.preparedEvidence[digest]) != digest {
		t.Fatal("restart did not reconstruct exactly the saved highest-prepared certificate")
	}
	if _, found := restarted.preparedEvidence[digestForEntry(volatile)]; found {
		t.Fatal("restart recovered an unsaved volatile certificate")
	}
}

func TestPrepareWriteErrorAfterDurabilityKeepsDiskLockWithoutSigning(t *testing.T) {
	for _, stage := range []string{"checkpoint-durable", "wal-truncated"} {
		t.Run(stage, func(t *testing.T) {
			node, store, cfg, observed, _, path := signingBoundaryNode(t)
			injected := errors.New("post-durable prepare Save error")
			store.compactionHook = func(reached string) error {
				if reached == stage {
					return injected
				}
				return nil
			}
			if _, _, err := node.propose(EntryCheckpoint, []byte("prepare-boundary")); !errors.Is(err, injected) {
				t.Fatalf("expected injected Save error, got %v", err)
			}
			if observed.calls != 0 || len(node.signedDigests) != 0 || len(node.pending) != 0 || node.persistenceErr == nil {
				t.Fatalf("failed prepare write must roll back memory and fence signing: calls=%d locks=%d pending=%d error=%v", observed.calls, len(node.signedDigests), len(node.pending), node.persistenceErr)
			}
			reopened, err := NewFileNodeStateStore(path)
			if err != nil {
				t.Fatal(err)
			}
			saved, err := reopened.Load()
			if err != nil || saved == nil || len(saved.SignedEntries) != 1 {
				t.Fatalf("Save error lost its already-durable prepare lock: state=%+v error=%v", saved, err)
			}
			restarted, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[1], reopened)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := restarted.propose(EntryCheckpoint, []byte("conflicting-after-restart")); err == nil {
				t.Fatal("restart accepted a conflicting value despite the saved prepare lock")
			}
			if observed.calls != 0 {
				t.Fatal("a conflicting restart proposal reached the signer")
			}
		})
	}
}

func TestCommitWriteErrorAfterDurabilityRestoresMemoryAndAtomicDiskEvidence(t *testing.T) {
	for _, stage := range []string{"checkpoint-durable", "wal-truncated"} {
		t.Run(stage, func(t *testing.T) {
			node, store, cfg, observed, signers, path := signingBoundaryNode(t)
			prepared := Entry{
				Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint, Payload: []byte("commit-boundary"),
				DeploymentVersion: cfg.DeploymentVersion, Epoch: cfg.Epoch, CommitteeVersion: committeeVersion(cfg), Lane: committeeLane(cfg),
			}
			digest := digestForEntry(prepared)
			for _, id := range []uint64{0, 1, 2} {
				signature, err := signers[id].Sign(types.SigningPurposeGBCPrepare, digest[:])
				if err != nil {
					t.Fatal(err)
				}
				prepared.Attestations = append(prepared.Attestations, Attestation{SignerID: id, Phase: AttestationPrepare, Signature: signature.Signature})
			}
			if err := node.log.VerifyPreparedEntry(prepared); err != nil {
				t.Fatalf("fixture lacks a valid prepare quorum: %v", err)
			}
			injected := errors.New("post-durable commit Save error")
			writes := 0
			store.compactionHook = func(reached string) error {
				if reached == stage {
					writes++
					if writes == 2 { // First write reserves prepare; second reserves commit plus evidence.
						return injected
					}
				}
				return nil
			}
			node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
			commitKey := voteRecordKey{Height: prepared.Height, View: prepared.View, Phase: AttestationCommit}
			if _, present := node.signedDigests[commitKey]; present || node.highestPrepared != nil || len(node.preparedEvidence) != 0 || node.persistenceErr == nil || observed.calls != 0 {
				t.Fatalf("failed commit Save did not restore all in-memory fields or fence signing: calls=%d highest=%+v evidence=%d error=%v", observed.calls, node.highestPrepared, len(node.preparedEvidence), node.persistenceErr)
			}
			reopened, err := NewFileNodeStateStore(path)
			if err != nil {
				t.Fatal(err)
			}
			restarted, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[1], reopened)
			if err != nil {
				t.Fatal(err)
			}
			if locked, ok := restarted.signedDigests[commitKey]; !ok || locked != commitDigestForEntry(prepared) {
				t.Fatal("restart did not recover the durable commit lock")
			}
			if restarted.highestPrepared == nil || !bytes.Equal(restarted.highestPrepared.Payload, prepared.Payload) {
				t.Fatal("restart did not recover the matching highest prepared value")
			}
			if _, ok := restarted.preparedEvidence[digest]; !ok {
				t.Fatal("restart did not recover the matching prepare evidence")
			}
			if observed.calls != 0 {
				t.Fatal("a signature was generated after failed persistence")
			}
		})
	}
}

func TestCertifiedObserverCannotSignCommitFromPrepareCertificate(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	observed := &observedCertifiedSigner{ConsensusSigner: signers[1]}
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 1, Observer: true, Committee: &committee, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
		ConsensusSigner: observed, KeyRegistry: registry, RequireCertifiedKeyLifecycle: true,
	}, NewChannelTransportSet(4, 64)[1], NewMemoryNodeStateStore())
	if err != nil {
		t.Fatal(err)
	}
	prepared := Entry{
		Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint, Payload: []byte("observer-prepared"),
		DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch, CommitteeVersion: committee.Version, Lane: GBCLane,
	}
	digest := digestForEntry(prepared)
	for _, id := range []uint64{0, 1, 2} {
		signature, err := signers[id].Sign(types.SigningPurposeGBCPrepare, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		prepared.Attestations = append(prepared.Attestations, Attestation{SignerID: id, Phase: AttestationPrepare, Signature: signature.Signature})
	}
	if err := node.log.VerifyPreparedEntry(prepared); err != nil {
		t.Fatalf("fixture lacks a valid prepare quorum: %v", err)
	}
	node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
	if observed.calls != 0 {
		t.Fatalf("read-only observer generated %d live commit signatures from a prepare certificate", observed.calls)
	}
	if len(node.signedDigests) != 0 || len(node.pending) != 0 || node.highestPrepared != nil {
		t.Fatal("read-only observer reserved a live vote or pending entry")
	}
	pe := &pendingEntry{entry: prepared, attestations: make(map[uint64]Attestation), commitAttestations: make(map[uint64]Attestation)}
	for _, att := range prepared.Attestations {
		pe.attestations[att.SignerID] = att
	}
	if node.checkAndPrepare(pe, prepared.Height) || pe.prepared || observed.calls != 0 || len(node.signedDigests) != 0 {
		t.Fatal("a quorum in a pre-existing pending entry granted an observer live vote authority")
	}
	committed := cloneEntry(prepared)
	commitDigest := commitDigestForEntry(committed)
	for _, id := range []uint64{0, 1, 2} {
		signature, err := signers[id].Sign(types.SigningPurposeGBCCommit, commitDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		committed.CommitAttestations = append(committed.CommitAttestations, Attestation{SignerID: id, Phase: AttestationCommit, Signature: signature.Signature})
	}
	node.handleCommitted(authenticatedGBCMessage(Message{Type: MsgCommitted, SenderID: 0, Entry: committed}))
	if node.Height() != prepared.Height+1 || observed.calls != 0 {
		t.Fatal("observer failed to catch up without casting a local vote")
	}
}

func TestCertifiedMemberStillSignsCommitThroughBothPreparePaths(t *testing.T) {
	for _, path := range []string{"received-certificate", "collected-quorum"} {
		t.Run(path, func(t *testing.T) {
			node, _, _, observed, signers, _ := signingBoundaryNode(t)
			var prepared Entry
			if path == "received-certificate" {
				prepared = Entry{Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint, Payload: []byte("legal-member"),
					DeploymentVersion: node.config.DeploymentVersion, Epoch: node.config.Epoch, CommitteeVersion: committeeVersion(node.config), Lane: committeeLane(node.config)}
				digest := digestForEntry(prepared)
				for _, id := range []uint64{0, 1, 2} {
					signature, err := signers[id].Sign(types.SigningPurposeGBCPrepare, digest[:])
					if err != nil {
						t.Fatal(err)
					}
					prepared.Attestations = append(prepared.Attestations, Attestation{SignerID: id, Phase: AttestationPrepare, Signature: signature.Signature})
				}
				node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
				if observed.calls != 1 {
					t.Fatalf("member generated %d signatures, want one commit", observed.calls)
				}
			} else {
				height, _, err := node.propose(EntryCheckpoint, []byte("legal-member"))
				if err != nil {
					t.Fatal(err)
				}
				prepared = cloneEntry(node.pending[height].entry)
				digest := digestForEntry(prepared)
				for _, id := range []uint64{0, 2} {
					signature, err := signers[id].Sign(types.SigningPurposeGBCPrepare, digest[:])
					if err != nil {
						t.Fatal(err)
					}
					node.handleAttest(authenticatedGBCMessage(Message{Type: MsgAttest, SenderID: id, Entry: prepared,
						Attestation: Attestation{SignerID: id, Phase: AttestationPrepare, Signature: signature.Signature}}))
				}
				if observed.calls != 2 {
					t.Fatalf("member generated %d signatures, want self-prepare then commit", observed.calls)
				}
			}
			pe := node.pending[prepared.Height]
			if pe == nil || !pe.prepared || node.highestPrepared == nil {
				t.Fatal("legitimate prepare path did not install its prepared state")
			}
			vote, ok := pe.commitAttestations[node.config.NodeID]
			if !ok || !node.verifyVotingAttestation(prepared, vote, AttestationCommit) {
				t.Fatal("member did not generate a verifiable commit signature")
			}
			saved, err := node.stateStore.Load()
			if err != nil || saved == nil || saved.HighestPrepared == nil {
				t.Fatalf("commit signature lacks saved prepared evidence: state=%+v error=%v", saved, err)
			}
		})
	}
}

func TestCertifiedOutsiderCannotSignCommitFromPrepareCertificate(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	keypair, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(9, domain, keypair.PublicKey); err != nil {
		t.Fatal(err)
	}
	actual, err := ebcrypto.NewEd25519ConsensusSigner(9, domain, keypair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	observed := &observedCertifiedSigner{ConsensusSigner: actual}
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 9, Committee: &committee, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
		ConsensusSigner: observed, KeyRegistry: registry, RequireCertifiedKeyLifecycle: true,
	}, NewChannelTransportSet(10, 64)[9], NewMemoryNodeStateStore())
	if err != nil {
		t.Fatal(err)
	}
	prepared := Entry{Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint, Payload: []byte("outsider-prepared"),
		DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch, CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(prepared)
	pe := &pendingEntry{entry: prepared, attestations: make(map[uint64]Attestation), commitAttestations: make(map[uint64]Attestation)}
	for _, id := range []uint64{0, 1, 2} {
		signature, err := signers[id].Sign(types.SigningPurposeGBCPrepare, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		att := Attestation{SignerID: id, Phase: AttestationPrepare, Signature: signature.Signature}
		prepared.Attestations = append(prepared.Attestations, att)
		pe.attestations[id] = att
	}
	node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
	if node.checkAndPrepare(pe, prepared.Height) || pe.prepared || observed.calls != 0 || len(node.signedDigests) != 0 || len(node.pending) != 0 {
		t.Fatal("an installed key outside the current committee obtained live commit authority")
	}
}

func TestActualGBCWireAttestationSelectsReceiverPendingPayload(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	transports := NewChannelTransportSet(4, 64)
	nodes := make(map[uint64]*Node)
	for _, id := range []uint64{0, 2, 3} {
		node, err := NewNodeWithStateStore(NodeConfig{
			NodeID: id, Committee: &committee, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
			ConsensusSigner: signers[id], KeyRegistry: registry, RequireCertifiedKeyLifecycle: true,
		}, transports[id], NewMemoryNodeStateStore())
		if err != nil {
			t.Fatal(err)
		}
		nodes[id] = node
	}
	first := Entry{Height: 1, View: 0, Type: EntryCheckpoint, Payload: []byte("pending-A"),
		DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch, CommitteeVersion: committee.Version, Lane: GBCLane}
	second := cloneEntry(first)
	second.Payload = []byte("pending-B")
	// A Byzantine proposer can authenticate two proposals, while the three
	// receiving nodes still execute their actual native proposal handlers.
	for _, proposal := range []*Entry{&first, &second} {
		digest := digestForEntry(*proposal)
		signature, err := signers[1].Sign(types.SigningPurposeGBCPrepare, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		proposal.Attestations = []Attestation{{SignerID: 1, Phase: AttestationPrepare, Signature: signature.Signature}}
	}
	nodes[0].handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: first}))
	nodes[2].handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: second}))
	nodes[3].handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: first}))
	if nodes[0].pending[1] == nil || nodes[2].pending[1] == nil || nodes[3].pending[1] == nil {
		t.Fatal("native proposal handlers did not establish the two pending contexts")
	}
	attestation := nodes[3].pending[1].attestations[3]
	message := Message{Type: MsgAttest, SenderID: 3, Entry: first, Attestation: attestation}
	transport := &P2PTransport{}
	wire := WireMessage{Type: message.Type, SenderID: message.SenderID}
	transport.fillWire(&wire, message)
	if wire.Entry == nil || wire.Entry.Type != "" || len(wire.Entry.Payload) != 0 {
		t.Fatal("actual MsgAttest encoder unexpectedly carried the pending business value")
	}
	octets, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var decoded WireMessage
	if err := json.Unmarshal(octets, &decoded); err != nil {
		t.Fatal(err)
	}
	received := transport.wireToMessage(decoded, 3, true)
	if received.Entry.Type != "" || len(received.Entry.Payload) != 0 {
		t.Fatal("wire decoder invented a business value absent from the packet")
	}
	if !nodes[0].verifyVotingAttestation(nodes[0].pending[1].entry, received.Attestation, AttestationPrepare) ||
		nodes[2].verifyVotingAttestation(nodes[2].pending[1].entry, received.Attestation, AttestationPrepare) {
		t.Fatal("signature verification did not use the receiver's own pending value")
	}
	nodes[0].handleAttest(received)
	nodes[2].handleAttest(received)
	if _, accepted := nodes[0].pending[1].attestations[3]; !accepted {
		t.Fatal("matching pending context did not retain the actual received signature")
	}
	if _, accepted := nodes[2].pending[1].attestations[3]; accepted {
		t.Fatal("different pending context accepted the same actual received signature")
	}
}
