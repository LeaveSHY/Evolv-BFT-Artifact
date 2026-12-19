package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"evolvbft/evolvbft/types"
)

// TestW2HistoricalReplayCannotAppendPredecessorDataAfterLiveSuccessorEntry
// protects the domain-transition boundary when the durable hand-off selector
// is absent.  Historical replay may fill an uncommitted prefix, but a
// predecessor-domain entry must never be appended after an already committed
// successor-domain entry.  Otherwise the append-only height check alone would
// permit a mixed-domain log image.
func TestW2HistoricalReplayCannotAppendPredecessorDataAfterLiveSuccessorEntry(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	node := fixture.node

	// Install one live successor entry using the compatibility verifier only to
	// construct the finite test image.  Restore the production verifier before
	// processing the untrusted historical response.
	currentDomain := types.SigningDomain{
		DeploymentVersion: fixture.response.AuthenticationDomain.DeploymentVersion,
		ConfigID:          fixture.newMembers.Version,
		Epoch:             fixture.response.AuthenticationDomain.Epoch,
		Lane:              GBCLane,
	}
	current := Entry{
		Height: 1, View: 0, DeploymentVersion: currentDomain.DeploymentVersion,
		Epoch: currentDomain.Epoch, Type: EntryCheckpoint, Payload: []byte{1},
		CommitteeVersion: currentDomain.ConfigID, Lane: currentDomain.Lane,
	}
	// Install the finite test signatures after constructing the successor entry.
	prepareDigest := digestForEntry(current)
	commitDigest := commitDigestForEntry(current)
	for _, signerID := range []uint64{4, 5, 6} {
		current.Attestations = append(current.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: pseudoSignature(signerID, prepareDigest)})
		current.CommitAttestations = append(current.CommitAttestations, Attestation{SignerID: signerID, Phase: AttestationCommit, Signature: pseudoSignature(signerID, commitDigest)})
	}

	node.mu.Lock()
	node.log.SetVerifier(defaultVerifyFunc)
	if err := node.applyCommittedEntryLocked(current); err != nil {
		node.mu.Unlock()
		t.Fatalf("install live successor entry for boundary test: %v", err)
	}
	node.log.SetVerifier(certifiedAttestationVerifier(node.config.KeyRegistry, fixture.response.AuthenticationDomain))
	prefixDigest, ok := node.log.PrefixDigest(1)
	if !ok {
		node.mu.Unlock()
		t.Fatal("successor prefix digest missing after live entry")
	}
	request := SyncRequest{
		RequestID:   bytes.Repeat([]byte{0xd1}, sha256.Size),
		RequesterID: node.config.NodeID, TargetID: fixture.response.ResponderID,
		FromHeight: 2, PrefixHeight: 1, TargetHeight: 2,
		PrefixDigest: append([]byte(nil), prefixDigest[:]...),
		Domain:       fixture.oldDomain, AuthenticationDomain: fixture.response.AuthenticationDomain,
	}
	if !node.signSyncRequestLocked(&request) {
		node.mu.Unlock()
		t.Fatal("could not authenticate historical request after live successor entry")
	}
	requestKey := hex.EncodeToString(request.RequestID)
	node.pendingSync[requestKey] = pendingSyncRequest{peer: fixture.response.ResponderID, request: cloneSyncRequest(request)}
	node.pendingSyncByPeer[fixture.response.ResponderID] = requestKey
	node.mu.Unlock()

	oldEntry := certifiedSyncEntry(t, fixture.oldDomain, 2, fixture.oldSigners)
	response := SyncResponse{
		RequestID:   append([]byte(nil), request.RequestID...),
		ResponseID:  bytes.Repeat([]byte{0xd2}, sha256.Size),
		ResponderID: fixture.response.ResponderID, TargetID: node.config.NodeID,
		CommitteeVersion: fixture.oldDomain.ConfigID,
		Domain:           fixture.oldDomain, AuthenticationDomain: request.AuthenticationDomain,
		FromHeight: request.FromHeight, PrefixHeight: request.PrefixHeight,
		TargetHeight: request.TargetHeight, PrefixDigest: append([]byte(nil), request.PrefixDigest...),
		Entries: []Entry{oldEntry},
	}
	resignSyncResponseForTest(t, &response, fixture.successorSigner)

	node.handleSyncResp(authenticatedGBCMessage(Message{Type: MsgSyncResp, SenderID: response.ResponderID, SyncResponse: &response}))
	if got := node.Log().Height(); got != 2 {
		t.Fatalf("historical predecessor entry was appended after live successor entry: next height=%d", got)
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	if _, exists := node.pendingSync[requestKey]; !exists || node.pendingSyncByPeer[response.ResponderID] != requestKey {
		t.Fatal("rejected mixed-domain historical response consumed its correlation")
	}
}
