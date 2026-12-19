package reconfig

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func networkHandoffStatement(t *testing.T, fixture coordinatorFixture, lane uint64) types.HandoffFenceStatement {
	t.Helper()
	transition := Transition{
		Version:     fixture.request.TransitionVersion,
		OldConfigID: fixture.request.OldConfigID,
		NewConfigID: fixture.request.NewConfigID,
		OldMembers:  append([]uint64(nil), fixture.request.OldMembers...),
		NewMembers:  append([]uint64(nil), fixture.request.NewMembers...),
	}
	for _, evidence := range fixture.evidence.Lanes {
		if evidence.Lane != lane {
			continue
		}
		statement, err := buildHandoffFenceStatement(fixture.request, fixture.authorityState, fixture.gbcCertificate, transition, evidence)
		if err != nil {
			t.Fatal(err)
		}
		return statement
	}
	t.Fatalf("fixture has no lane %d evidence", lane)
	return types.HandoffFenceStatement{}
}

func networkHandoffSignerProvider(identityID uint64, signer ebcrypto.ConsensusSigner) ebcrypto.ConsensusSignerProvider {
	return ebcrypto.ConsensusSignerProviderFunc(func(requestedID uint64, domain types.SigningDomain, expected ed25519.PublicKey) (ebcrypto.ConsensusSigner, error) {
		if signer == nil || requestedID != identityID || signer.IdentityID() != requestedID || signer.Domain() != domain || !bytes.Equal(signer.PublicKey(), expected) {
			return nil, errors.New("test signer provider rejected identity, domain, or key")
		}
		return signer, nil
	})
}

func TestNetworkHandoffFenceIgnoresEarlyRemoteRequest(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	statement := networkHandoffStatement(t, fixture, 0)
	signer := coordinatorSigner(1, statement.OldDomain)
	authority, err := NewNetworkHandoffFenceAuthority(NetworkHandoffFenceAuthorityConfig{
		LocalIdentity: 1, SignerProvider: networkHandoffSignerProvider(1, signer),
		Publish: func([]byte) error { return nil }, Inbound: make(chan []byte), Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	request, err := encodeHandoffFenceWireMessage(handoffFenceWireRequest, statement, nil)
	if err != nil {
		t.Fatal(err)
	}
	authority.handleWireMessage(request)
	if record, err := signer.(ebcrypto.HandoffFenceSigner).HandoffFenceRecord(); err != nil || record != nil {
		t.Fatalf("an early remote request created local signing authority: record=%+v err=%v", record, err)
	}
	authority.mu.Lock()
	sessions := len(authority.sessions)
	authority.mu.Unlock()
	if sessions != 0 {
		t.Fatalf("an early remote request created %d unauthorized sessions", sessions)
	}
}

func TestNetworkHandoffFenceRejectsConflictingStatementForDomain(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	statement := networkHandoffStatement(t, fixture, 0)
	signer := coordinatorSigner(1, statement.OldDomain)
	authority, err := NewNetworkHandoffFenceAuthority(NetworkHandoffFenceAuthorityConfig{
		LocalIdentity: 1, SignerProvider: networkHandoffSignerProvider(1, signer),
		Publish: func([]byte) error { return nil }, Inbound: make(chan []byte), Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	registry := fixture.registries[0]
	if _, err := authority.Certify(statement, []uint64{1}, 1, registry); err != nil {
		t.Fatalf("certify first statement: %v", err)
	}
	conflicting := cloneHandoffFenceStatement(statement)
	conflicting.AuthorityStateDigest[0] ^= 0xff
	if _, err := authority.Certify(conflicting, []uint64{1}, 1, registry); err == nil {
		t.Fatal("same old domain accepted a conflicting handoff statement")
	}
}

func TestNetworkHandoffFenceRetryAcceptsEquivalentRegistry(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	statement := networkHandoffStatement(t, fixture, 0)
	signer := coordinatorSigner(1, statement.OldDomain)
	authority, err := NewNetworkHandoffFenceAuthority(NetworkHandoffFenceAuthorityConfig{
		LocalIdentity: 1, SignerProvider: networkHandoffSignerProvider(1, signer),
		Publish: func([]byte) error { return nil }, Inbound: make(chan []byte), Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	registry := fixture.registries[0]
	first, err := authority.Certify(statement, []uint64{1}, 1, registry)
	if err != nil {
		t.Fatal(err)
	}
	cloned, err := registry.Clone()
	if err != nil {
		t.Fatal(err)
	}
	second, err := authority.Certify(statement, []uint64{1}, 1, cloned)
	if err != nil || !bytes.Equal(first.Signatures[0].Signature, second.Signatures[0].Signature) {
		t.Fatalf("same authenticated retry failed: %v", err)
	}
	if _, err := authority.Certify(statement, []uint64{2}, 1, cloned); err == nil {
		t.Fatal("retry substituted the member set")
	}
	different := ebcrypto.NewKeyRegistry(fixture.authorityKeys)
	if _, err := authority.Certify(statement, []uint64{1}, 1, different); err == nil {
		t.Fatal("retry substituted the key registry")
	}
}

func TestNetworkHandoffFenceDeduplicatesVotesAndRetransmits(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	statement := networkHandoffStatement(t, fixture, 0)
	localSigner := coordinatorSigner(1, statement.OldDomain)
	var publishMu sync.Mutex
	var requests [][]byte
	votePublishes := 0
	authority, err := NewNetworkHandoffFenceAuthority(NetworkHandoffFenceAuthorityConfig{
		LocalIdentity: 1, SignerProvider: networkHandoffSignerProvider(1, localSigner),
		Publish: func(payload []byte) error {
			message, err := decodeHandoffFenceWireMessage(payload)
			if err != nil {
				return err
			}
			publishMu.Lock()
			defer publishMu.Unlock()
			if message.Type == handoffFenceWireRequest {
				requests = append(requests, append([]byte(nil), payload...))
			} else if message.Type == handoffFenceWireVote {
				votePublishes++
			}
			return nil
		},
		Inbound: make(chan []byte), Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	type result struct {
		certificate HandoffFenceCertificate
		err         error
	}
	resultCh := make(chan result, 1)
	go func() {
		certificate, err := authority.Certify(statement, []uint64{1, 2}, 2, fixture.registries[0])
		resultCh <- result{certificate: certificate, err: err}
	}()
	deadline := time.Now().Add(time.Second)
	var request []byte
	for len(request) == 0 && time.Now().Before(deadline) {
		publishMu.Lock()
		if len(requests) != 0 {
			request = append([]byte(nil), requests[0]...)
		}
		publishMu.Unlock()
		if len(request) == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	if len(request) == 0 {
		t.Fatal("local authorization did not publish a handoff request")
	}
	authority.handleWireMessage(request)
	remoteSigner := coordinatorSigner(2, statement.OldDomain).(ebcrypto.HandoffFenceSigner)
	remoteVote, err := remoteSigner.FenceAndSign(statement)
	if err != nil {
		t.Fatal(err)
	}
	voteBytes, err := encodeHandoffFenceWireMessage(handoffFenceWireVote, statement, &remoteVote)
	if err != nil {
		t.Fatal(err)
	}
	authority.handleWireMessage(voteBytes)
	authority.handleWireMessage(voteBytes)
	resultValue := <-resultCh
	if resultValue.err != nil {
		t.Fatal(resultValue.err)
	}
	if len(resultValue.certificate.Signatures) != 2 {
		t.Fatalf("duplicate/replayed vote changed the certificate cardinality: %d", len(resultValue.certificate.Signatures))
	}
	publishMu.Lock()
	publishedVotes := votePublishes
	publishMu.Unlock()
	if publishedVotes < 2 {
		t.Fatalf("authorized retry did not retransmit the local vote: publishes=%d", publishedVotes)
	}
}

func TestNetworkHandoffFenceTimeoutLeavesPredecessorFenced(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	statement := networkHandoffStatement(t, fixture, 0)
	localSigner := coordinatorSigner(1, statement.OldDomain)
	authority, err := NewNetworkHandoffFenceAuthority(NetworkHandoffFenceAuthorityConfig{
		LocalIdentity: 1, SignerProvider: networkHandoffSignerProvider(1, localSigner),
		Publish: func([]byte) error { return nil }, Inbound: make(chan []byte), Timeout: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	if _, err := authority.Certify(statement, []uint64{1, 2}, 2, fixture.registries[0]); err == nil {
		t.Fatal("handoff certification unexpectedly succeeded without a quorum")
	}
	if _, err := localSigner.Sign(types.SigningPurposeVote, []byte("late predecessor vote")); err == nil {
		t.Fatal("quorum timeout re-enabled predecessor voting")
	}
}
