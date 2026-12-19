package gbc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// Observe a real prepare signature and inject a wrapper error either before
// its primitive call or after it. This is not an OS-lease failure simulation.
type onceFailingPrepareSigner struct {
	ebcrypto.ConsensusSigner
	afterPrimitive bool
	prepareCalls   int
	inputs         [][]byte
	outputs        []types.DomainSignature
}

func (s *onceFailingPrepareSigner) Sign(purpose types.SigningPurpose, payload []byte) (types.DomainSignature, error) {
	if purpose != types.SigningPurposeGBCPrepare {
		return s.ConsensusSigner.Sign(purpose, payload)
	}
	s.prepareCalls++
	s.inputs = append(s.inputs, append([]byte(nil), payload...))
	if s.prepareCalls == 1 && !s.afterPrimitive {
		return types.DomainSignature{}, errors.New("injected pre-sign wrapper error")
	}
	signature, err := s.ConsensusSigner.Sign(purpose, payload)
	if err != nil {
		return signature, err
	}
	s.outputs = append(s.outputs, signature)
	if s.prepareCalls == 1 {
		return types.DomainSignature{}, errors.New("injected post-sign wrapper error")
	}
	return signature, nil
}

// The valid input witness starts with the actual proposer and other native
// handlers, each using its own file-backed reservation. Delivery order is
// controlled in process; the helper does not claim socket/event-loop coverage.
func nativeProposalAndEarlyVotes(t *testing.T, cfg NodeConfig, signers map[uint64]ebcrypto.ConsensusSigner, entry Entry) (Entry, []Message) {
	t.Helper()
	makeProducer := func(actor uint64) *Node {
		t.Helper()
		producerCfg := cfg
		producerCfg.NodeID = actor
		producerCfg.ConsensusSigner = signers[actor]
		store, err := NewFileNodeStateStore(filepath.Join(t.TempDir(), "producer.state.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		producer, err := NewNodeWithStateStore(producerCfg, NewChannelTransportSet(4, 64)[actor], store)
		if err != nil {
			t.Fatal(err)
		}
		return producer
	}
	proposer := makeProducer(1)
	if _, _, err := proposer.propose(entry.Type, entry.Payload); err != nil {
		t.Fatal(err)
	}
	proposal := cloneEntry(proposer.pending[entry.Height].entry)
	if digestForEntry(proposal) != digestForEntry(entry) {
		t.Fatal("native proposer selected a different target or business input")
	}
	var early []Message
	for _, actor := range []uint64{0, 3} {
		producer := makeProducer(actor)
		producer.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: proposal}))
		pending := producer.pending[entry.Height]
		if pending == nil {
			t.Fatal("native early-vote producer did not admit the actual proposal")
		}
		att, exists := pending.attestations[actor]
		if !exists || !producer.verifyVotingAttestation(proposal, att, AttestationPrepare) {
			t.Fatal("native early-vote producer did not retain its own valid share")
		}
		early = append(early, authenticatedGBCMessage(Message{Type: MsgAttest, SenderID: actor,
			Entry: proposal, Attestation: att}))
	}
	return proposal, early
}

func TestNativeReceivedProposalSignatureFailureRetainsEarlyVotesForExactRetry(t *testing.T) {
	for _, failure := range []string{"before-primitive", "after-primitive"} {
		t.Run(failure, func(t *testing.T) {
			node, store, cfg, _, signers, _ := signingBoundaryNodeForIdentity(t, 2)
			failing := &onceFailingPrepareSigner{ConsensusSigner: node.config.ConsensusSigner,
				afterPrimitive: failure == "after-primitive"}
			node.config.ConsensusSigner = failing
			entry := Entry{Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint,
				Payload: []byte("early-vote-exact-retry"), DeploymentVersion: cfg.DeploymentVersion,
				Epoch: cfg.Epoch, CommitteeVersion: committeeVersion(cfg), Lane: committeeLane(cfg)}
			digest := digestForEntry(entry)
			prepare := func(actor uint64, value Entry) Attestation {
				t.Helper()
				input := digestForEntry(value)
				signature, err := signers[actor].Sign(types.SigningPurposeGBCPrepare, input[:])
				if err != nil {
					t.Fatal(err)
				}
				return Attestation{SignerID: actor, Phase: AttestationPrepare, Signature: signature.Signature}
			}
			// Real native producers supplied these votes before this receiver got
			// the proposal. Its raw cache does not yet grant them voting authority.
			proposalEntry, early := nativeProposalAndEarlyVotes(t, cfg, signers, entry)
			for _, message := range early {
				node.handleAttest(message)
			}
			if len(node.orphanAttestations[entry.Height]) != 2 {
				t.Fatal("early native votes did not enter the real orphan cache")
			}
			entry.Attestations = proposalEntry.Attestations
			proposal := authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: entry})
			node.handlePropose(proposal)
			if failing.prepareCalls != 1 || node.pending[entry.Height] != nil {
				t.Fatal("first proposal did not reach the intended signature-error slice")
			}
			saved, err := store.Load()
			if err != nil || saved == nil {
				t.Fatalf("failed signature lost the durable reservation: %v", err)
			}
			reserved := false
			for _, lock := range saved.SignedEntries {
				if lock.Height == entry.Height && lock.View == entry.View && lock.Phase == AttestationPrepare {
					reserved = lock.DigestHex == hex.EncodeToString(digest[:])
				}
			}
			if !reserved {
				t.Fatal("failed signer has no exact prior durable prepare reservation")
			}
			if len(node.orphanAttestations[entry.Height]) != 2 {
				t.Fatal("signature failure discarded early votes before installing their pending owner")
			}
			// A conflicting retry must neither invoke the signer nor consume the
			// retained inputs. The original durable reservation still protects it.
			conflicting := cloneEntry(entry)
			conflicting.Payload = []byte("conflicting-retry")
			conflicting.Attestations = []Attestation{prepare(1, conflicting)}
			node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: conflicting}))
			if failing.prepareCalls != 1 || len(node.orphanAttestations[entry.Height]) != 2 {
				t.Fatal("conflicting retry invoked the signer or consumed retained early inputs")
			}
			node.handlePropose(proposal)
			pending := node.pending[entry.Height]
			if failing.prepareCalls != 2 || pending == nil || !pending.prepared {
				t.Fatal("exact retry failed to use the retained early votes to form a prepare certificate")
			}
			if _, exists := node.orphanAttestations[entry.Height]; exists {
				t.Fatal("successfully installed proposal retained its consumed orphan cache")
			}
			if len(pending.attestations) != 4 || !bytes.Equal(failing.inputs[0], failing.inputs[1]) {
				t.Fatal("exact retry lost a voter or changed the reserved signing input")
			}
			if vote, ok := pending.commitAttestations[2]; !ok || !node.verifyVotingAttestation(entry, vote, AttestationCommit) {
				t.Fatal("legal retry did not produce a valid real local commit share")
			}
			wantOutputs := 1
			if failing.afterPrimitive {
				wantOutputs = 2
			}
			if len(failing.outputs) != wantOutputs {
				t.Fatal("primitive-signature observations do not match the failure slice")
			}
			for _, output := range failing.outputs {
				preimage, err := types.DomainSigningBytes(output.Domain, output.Purpose, digest[:])
				if err != nil || !ed25519.Verify(failing.PublicKey(), preimage, output.Signature) {
					t.Fatal("observed prepare output is not a real signature over the reserved input")
				}
			}
			node.handlePropose(proposal)
			if failing.prepareCalls != 2 {
				t.Fatal("duplicate installed proposal produced another local prepare signature")
			}
		})
	}
}

func TestNativeReceivedProposalRetryRevalidatesRetainedEarlyVotes(t *testing.T) {
	node, _, cfg, _, signers, _ := signingBoundaryNodeForIdentity(t, 2)
	failing := &onceFailingPrepareSigner{ConsensusSigner: node.config.ConsensusSigner, afterPrimitive: true}
	node.config.ConsensusSigner = failing
	entry := Entry{Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint,
		Payload: []byte("revalidate-retained-early-votes"), DeploymentVersion: cfg.DeploymentVersion,
		Epoch: cfg.Epoch, CommitteeVersion: committeeVersion(cfg), Lane: committeeLane(cfg)}
	for _, actor := range []uint64{0, 1, 3} {
		value := cloneEntry(entry)
		if actor == 3 {
			value.Payload = []byte("other-business-value")
		}
		digest := digestForEntry(value)
		signature, err := signers[actor].Sign(types.SigningPurposeGBCPrepare, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		att := Attestation{SignerID: actor, Phase: AttestationPrepare, Signature: signature.Signature}
		if actor == 1 {
			entry.Attestations = []Attestation{att}
		} else {
			node.handleAttest(authenticatedGBCMessage(Message{Type: MsgAttest, SenderID: actor, Entry: entry, Attestation: att}))
		}
	}
	proposal := authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: entry})
	node.handlePropose(proposal)
	if failing.prepareCalls != 1 || len(node.orphanAttestations[entry.Height]) != 2 {
		t.Fatal("failed proposal did not retain the exact early-input cache")
	}
	node.handlePropose(proposal)
	pending := node.pending[entry.Height]
	if pending == nil || !pending.prepared || len(pending.attestations) != 3 {
		t.Fatal("valid early vote did not survive retry or invalid early vote was counted")
	}
	if _, counted := pending.attestations[3]; counted {
		t.Fatal("retention promoted an unverified signature for another business value")
	}
}

func TestNativeReceivedProposalRestartRequiresFreshEarlyInputs(t *testing.T) {
	node, _, cfg, _, signers, path := signingBoundaryNodeForIdentity(t, 2)
	failing := &onceFailingPrepareSigner{ConsensusSigner: node.config.ConsensusSigner, afterPrimitive: true}
	node.config.ConsensusSigner = failing
	entry := Entry{Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint,
		Payload: []byte("restart-requires-real-inputs"), DeploymentVersion: cfg.DeploymentVersion,
		Epoch: cfg.Epoch, CommitteeVersion: committeeVersion(cfg), Lane: committeeLane(cfg)}
	proposalEntry, early := nativeProposalAndEarlyVotes(t, cfg, signers, entry)
	entry.Attestations = proposalEntry.Attestations
	for _, message := range early {
		node.handleAttest(message)
	}
	proposal := authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: entry})
	node.handlePropose(proposal)
	if failing.prepareCalls != 1 || len(node.orphanAttestations[entry.Height]) != 2 {
		t.Fatal("failed proposal did not reach the retained-but-unsaved input boundary")
	}
	reopened, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[2], reopened)
	if err != nil {
		t.Fatal(err)
	}
	if len(restarted.orphanAttestations) != 0 || restarted.pending[entry.Height] != nil {
		t.Fatal("restart invented unsaved early inputs or a pending candidate")
	}
	restarted.handlePropose(proposal)
	pending := restarted.pending[entry.Height]
	if pending == nil || pending.prepared || len(pending.attestations) != 2 {
		t.Fatal("restart reconstructed a prepare quorum from inputs it no longer held")
	}
	// Only actual new message handling can restore the missing votes.
	for _, message := range early {
		restarted.handleAttest(message)
	}
	if !pending.prepared {
		t.Fatal("fresh valid input delivery failed to enable progress after restart")
	}
}
