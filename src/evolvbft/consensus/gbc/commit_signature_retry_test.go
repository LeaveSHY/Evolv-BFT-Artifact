package gbc

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// Inject one wrapper error after the real signer generated its commit share.
// This models the callback boundary; it is not an OS-lease failure trace.
type onceFailingCommitSigner struct {
	ebcrypto.ConsensusSigner
	commitCalls int
	inputs      [][]byte
	outputs     []types.DomainSignature
}

func (s *onceFailingCommitSigner) Sign(purpose types.SigningPurpose, payload []byte) (types.DomainSignature, error) {
	signature, err := s.ConsensusSigner.Sign(purpose, payload)
	if err != nil || purpose != types.SigningPurposeGBCCommit {
		return signature, err
	}
	s.commitCalls++
	s.inputs = append(s.inputs, append([]byte(nil), payload...))
	s.outputs = append(s.outputs, signature)
	if s.commitCalls == 1 {
		return types.DomainSignature{}, errors.New("injected post-sign wrapper error")
	}
	return signature, nil
}

func TestNativePrepareCertificateRetriesUnreleasedCommitSignature(t *testing.T) {
	for _, path := range []string{"received-certificate", "collected-quorum"} {
		t.Run(path, func(t *testing.T) {
			node, store, _, _, signers, _ := signingBoundaryNode(t)
			failing := &onceFailingCommitSigner{ConsensusSigner: node.config.ConsensusSigner}
			node.config.ConsensusSigner = failing
			prepared := Entry{Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint,
				Payload: []byte("retry-unreleased-commit"), DeploymentVersion: node.config.DeploymentVersion,
				Epoch: node.config.Epoch, CommitteeVersion: committeeVersion(node.config), Lane: committeeLane(node.config)}
			digest := digestForEntry(prepared)
			for _, actor := range []uint64{0, 1, 2} {
				signature, err := signers[actor].Sign(types.SigningPurposeGBCPrepare, digest[:])
				if err != nil {
					t.Fatal(err)
				}
				prepared.Attestations = append(prepared.Attestations,
					Attestation{SignerID: actor, Phase: AttestationPrepare, Signature: signature.Signature})
			}
			if path == "collected-quorum" {
				if _, _, err := node.propose(prepared.Type, prepared.Payload); err != nil {
					t.Fatal(err)
				}
				for _, att := range prepared.Attestations {
					if att.SignerID != node.config.NodeID {
						node.handleAttest(authenticatedGBCMessage(Message{Type: MsgAttest,
							SenderID: att.SignerID, Entry: prepared, Attestation: att}))
					}
				}
			} else {
				node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
			}
			pending := node.pending[prepared.Height]
			if pending == nil || !pending.prepared || failing.commitCalls != 1 {
				t.Fatal("first actual commit call did not reach the intended wrapper-error slice")
			}
			if _, exists := pending.commitAttestations[node.config.NodeID]; exists {
				t.Fatal("failed wrapper released a local commit vote")
			}
			saved, err := store.Load()
			if err != nil || saved.HighestPrepared == nil || digestForEntry(*saved.HighestPrepared) != digest {
				t.Fatal("wrapper failure lost the durably prepared value")
			}
			node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
			vote, exists := node.pending[prepared.Height].commitAttestations[node.config.NodeID]
			if failing.commitCalls != 2 || !exists || !node.verifyVotingAttestation(prepared, vote, AttestationCommit) {
				t.Fatalf("matching certificate did not retry the unreleased share: calls=%d vote=%v", failing.commitCalls, exists)
			}
			if !bytes.Equal(failing.inputs[0], failing.inputs[1]) {
				t.Fatal("retry changed the previously reserved commit digest")
			}
			for _, signature := range failing.outputs {
				preimage, err := types.DomainSigningBytes(signature.Domain, signature.Purpose, failing.inputs[0])
				if err != nil || !ed25519.Verify(failing.PublicKey(), preimage, signature.Signature) {
					t.Fatal("wrapper error did not follow a real signature over the exact retry input")
				}
			}
			node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
			if failing.commitCalls != 2 {
				t.Fatal("already generated local commit share was signed again")
			}
		})
	}
}

func TestNativeUnreleasedCommitRetryRechecksAuthorityAndTarget(t *testing.T) {
	for _, rejection := range []string{"observer", "historical-prefix", "view-freeze", "exposed-key", "wrong-view", "wrong-domain", "conflicting-payload", "missing-reservation", "conflicting-reservation"} {
		t.Run(rejection, func(t *testing.T) {
			node, store, _, _, signers, _ := signingBoundaryNode(t)
			failing := &onceFailingCommitSigner{ConsensusSigner: node.config.ConsensusSigner}
			node.config.ConsensusSigner = failing
			prepared := Entry{Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint,
				Payload: []byte("guarded-commit-retry"), DeploymentVersion: node.config.DeploymentVersion,
				Epoch: node.config.Epoch, CommitteeVersion: committeeVersion(node.config), Lane: committeeLane(node.config)}
			digest := digestForEntry(prepared)
			for _, actor := range []uint64{0, 1, 2} {
				signature, err := signers[actor].Sign(types.SigningPurposeGBCPrepare, digest[:])
				if err != nil {
					t.Fatal(err)
				}
				prepared.Attestations = append(prepared.Attestations,
					Attestation{SignerID: actor, Phase: AttestationPrepare, Signature: signature.Signature})
			}
			node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
			if failing.commitCalls != 1 {
				t.Fatal("first call did not reach the injected post-sign error")
			}
			before, err := store.Load()
			if err != nil || before.HighestPrepared == nil {
				t.Fatal("first call has no durable prepared origin")
			}
			candidate := cloneEntry(prepared)
			switch rejection {
			case "observer":
				node.config.Observer = true
			case "historical-prefix":
				node.pendingHistoricalPrefix = &PendingHistoricalPrefixV1{}
			case "view-freeze":
				node.viewChangeFrozen = true
			case "exposed-key":
				if err := node.config.KeyRegistry.MarkCompromised(node.config.NodeID, gbcSigningDomain(node.config)); err != nil {
					t.Fatal(err)
				}
			case "wrong-view":
				candidate.View++
			case "wrong-domain":
				candidate.CommitteeVersion++
			case "conflicting-payload":
				candidate.Payload = []byte("different-business-value")
			case "missing-reservation":
				delete(node.signedDigests, voteRecordKey{Height: prepared.Height, View: prepared.View, Phase: AttestationCommit})
			case "conflicting-reservation":
				node.signedDigests[voteRecordKey{Height: prepared.Height, View: prepared.View, Phase: AttestationCommit}] = [32]byte{}
			}
			node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &candidate}))
			if failing.commitCalls != 1 {
				t.Fatal("retry bypassed an existing authority or target guard")
			}
			if _, exists := node.pending[prepared.Height].commitAttestations[node.config.NodeID]; exists {
				t.Fatal("rejected retry created a local commit share")
			}
			after, err := store.Load()
			if err != nil || digestForEntry(*after.HighestPrepared) != digestForEntry(*before.HighestPrepared) {
				t.Fatal("rejected retry changed the saved prepared value")
			}
		})
	}
}

func TestNativeCommitRetryAfterRestartUsesSavedPreparedOrigin(t *testing.T) {
	node, store, cfg, _, signers, path := signingBoundaryNode(t)
	failing := &onceFailingCommitSigner{ConsensusSigner: cfg.ConsensusSigner}
	node.config.ConsensusSigner = failing
	prepared := Entry{Height: node.Height(), View: node.CurrentView(), Type: EntryCheckpoint,
		Payload: []byte("restart-unreleased-commit"), DeploymentVersion: cfg.DeploymentVersion,
		Epoch: cfg.Epoch, CommitteeVersion: committeeVersion(cfg), Lane: committeeLane(cfg)}
	digest := digestForEntry(prepared)
	for _, actor := range []uint64{0, 1, 2} {
		signature, err := signers[actor].Sign(types.SigningPurposeGBCPrepare, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		prepared.Attestations = append(prepared.Attestations,
			Attestation{SignerID: actor, Phase: AttestationPrepare, Signature: signature.Signature})
	}
	node.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
	saved, err := store.Load()
	if err != nil || saved.HighestPrepared == nil || failing.commitCalls != 1 {
		t.Fatal("restart fixture lacks a durable prepared entry after the wrapper error")
	}
	reopened, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConsensusSigner = failing
	restarted, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[1], reopened)
	if err != nil {
		t.Fatal(err)
	}
	restarted.handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 0, Prepared: &prepared}))
	pe := restarted.pending[prepared.Height]
	if pe == nil || failing.commitCalls != 2 || !bytes.Equal(failing.inputs[0], failing.inputs[1]) {
		t.Fatal("restart did not retry the same saved commit reservation")
	}
	vote, exists := pe.commitAttestations[cfg.NodeID]
	if !exists || !restarted.verifyVotingAttestation(prepared, vote, AttestationCommit) {
		t.Fatal("recovered reservation did not produce its valid commit share")
	}
}
