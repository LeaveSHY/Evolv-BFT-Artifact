package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func certifiedSyncEntry(t *testing.T, domain types.SigningDomain, height uint64, signers map[uint64]ebcrypto.ConsensusSigner) Entry {
	t.Helper()
	entry := Entry{
		Height: height, View: 0, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
		Type: EntryCheckpoint, Payload: []byte{byte(height)}, CommitteeVersion: domain.ConfigID, Lane: domain.Lane,
	}
	prepareDigest := digestForEntry(entry)
	commitDigest := commitDigestForEntry(entry)
	for signerID := uint64(0); signerID < 3; signerID++ {
		prepare, err := signers[signerID].Sign(types.SigningPurposeGBCPrepare, prepareDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		commit, err := signers[signerID].Sign(types.SigningPurposeGBCCommit, commitDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: prepare.Signature})
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{SignerID: signerID, Phase: AttestationCommit, Signature: commit.Signature})
	}
	return entry
}

func newCertifiedSyncNode(t *testing.T, nodeID uint64, committee GBCCommitteeConfig, domain types.SigningDomain, registry *ebcrypto.KeyRegistry, signer ebcrypto.ConsensusSigner, transport Transport, maxEntries int) *Node {
	t.Helper()
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: nodeID, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
		Committee: &committee, ConsensusSigner: signer, KeyRegistry: registry,
		RequireCertifiedKeyLifecycle: true, SyncMaxEntries: maxEntries,
		SyncMaxBytes: 1 << 20, SyncRequestsPerSecond: 16,
	}, transport, NewMemoryNodeStateStore())
	if err != nil {
		t.Fatal(err)
	}
	return node
}

func receiveChannelMessage(t *testing.T, transport *ChannelTransport) Message {
	t.Helper()
	select {
	case message := <-transport.inbox:
		return message
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for GBC channel message")
		return Message{}
	}
}

func assertNoChannelMessage(t *testing.T, transport *ChannelTransport) {
	t.Helper()
	select {
	case message := <-transport.inbox:
		t.Fatalf("unexpected GBC message: %+v", message)
	case <-time.After(30 * time.Millisecond):
	}
}

func prepareSyncPair(t *testing.T) (*Node, *Node, *ChannelTransport, *ChannelTransport, Message, Message, map[uint64]ebcrypto.ConsensusSigner) {
	t.Helper()
	committee, domain, registry, signers := secureGBCFixture(t)
	transports := NewChannelTransportSet(4, 64)
	responder := newCertifiedSyncNode(t, 0, committee, domain, registry, signers[0], transports[0], 8)
	requester := newCertifiedSyncNode(t, 1, committee, domain, registry, signers[1], transports[1], 8)
	first := certifiedSyncEntry(t, domain, 1, signers)
	second := certifiedSyncEntry(t, domain, 2, signers)
	responder.mu.Lock()
	if err := responder.applyCommittedEntryLocked(first); err != nil {
		responder.mu.Unlock()
		t.Fatal(err)
	}
	if err := responder.applyCommittedEntryLocked(second); err != nil {
		responder.mu.Unlock()
		t.Fatal(err)
	}
	responder.mu.Unlock()

	requester.handleCommitted(authenticatedGBCMessage(Message{Type: MsgCommitted, SenderID: 0, Entry: second}))
	request := receiveChannelMessage(t, transports[0])
	responder.handleSyncReq(request)
	response := receiveChannelMessage(t, transports[1])
	return responder, requester, transports[0], transports[1], request, response, signers
}

func resignSyncResponseForTest(t *testing.T, response *SyncResponse, signer ebcrypto.ConsensusSigner) {
	t.Helper()
	entriesDigest, err := syncEntriesDigest(response.Entries)
	if err != nil {
		t.Fatal(err)
	}
	response.EntriesDigest = append([]byte(nil), entriesDigest[:]...)
	payload, err := syncResponseSigningBytes(*response)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(types.SigningPurposeGBCSyncResponse, payload)
	if err != nil {
		t.Fatal(err)
	}
	response.Signature = append([]byte(nil), signature.Signature...)
}

func TestSyncEntriesDigestUsesCanonicalLengthPrefixedEntries(t *testing.T) {
	_, _, _, _, _, responseMessage, _ := prepareSyncPair(t)
	entries := responseMessage.SyncResponse.Entries

	got, err := syncEntriesDigest(entries)
	if err != nil {
		t.Fatalf("sync entries digest: %v", err)
	}
	var canonical bytes.Buffer
	for _, entry := range entries {
		encoded, marshalErr := json.Marshal(entry)
		if marshalErr != nil {
			t.Fatalf("marshal entry: %v", marshalErr)
		}
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(encoded)))
		canonical.Write(length[:])
		canonical.Write(encoded)
	}
	want := sha256.Sum256(canonical.Bytes())
	if got != want {
		t.Fatalf("sync entries digest is not canonical length-prefixed encoding: got %x want %x", got, want)
	}
}

func pendingSyncCount(node *Node) int {
	node.mu.Lock()
	defer node.mu.Unlock()
	return len(node.pendingSync)
}

func TestCertifiedSyncAuthenticatesBindsAndBatchesCatchUp(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	transports := NewChannelTransportSet(4, 64)
	responder := newCertifiedSyncNode(t, 0, committee, domain, registry, signers[0], transports[0], 1)
	requester := newCertifiedSyncNode(t, 1, committee, domain, registry, signers[1], transports[1], 1)
	first := certifiedSyncEntry(t, domain, 1, signers)
	second := certifiedSyncEntry(t, domain, 2, signers)
	responder.mu.Lock()
	if err := responder.applyCommittedEntryLocked(first); err != nil {
		responder.mu.Unlock()
		t.Fatal(err)
	}
	if err := responder.applyCommittedEntryLocked(second); err != nil {
		responder.mu.Unlock()
		t.Fatal(err)
	}
	responder.mu.Unlock()

	requester.handleCommitted(authenticatedGBCMessage(Message{Type: MsgCommitted, SenderID: 0, Entry: second}))
	requestMessage := receiveChannelMessage(t, transports[0])
	if requestMessage.SyncRequest == nil || requestMessage.SyncRequest.TargetHeight != 2 || requestMessage.SyncRequest.PrefixHeight != 0 || len(requestMessage.SyncRequest.Signature) != ed25519.SignatureSize {
		t.Fatalf("catch-up request lacks authenticated prefix/target binding: %+v", requestMessage.SyncRequest)
	}

	forged := cloneSyncRequest(*requestMessage.SyncRequest)
	forged.PrefixDigest[0] ^= 0xff
	responder.handleSyncReq(authenticatedGBCMessage(Message{Type: MsgSyncReq, SenderID: 1, SyncRequest: &forged}))
	assertNoChannelMessage(t, transports[1])

	responder.handleSyncReq(authenticatedGBCMessage(requestMessage))
	firstResponse := receiveChannelMessage(t, transports[1])
	if firstResponse.SyncResponse == nil || len(firstResponse.SyncResponse.Entries) != 1 || firstResponse.SyncResponse.Entries[0].Height != 1 {
		t.Fatalf("first bounded response = %+v", firstResponse.SyncResponse)
	}
	if firstResponse.SyncResponse.ResponderID != 0 || firstResponse.SyncResponse.TargetID != 1 || firstResponse.SyncResponse.CommitteeVersion != domain.ConfigID || firstResponse.SyncResponse.Domain != domain || len(firstResponse.SyncResponse.ResponseID) != 32 || len(firstResponse.SyncResponse.EntriesDigest) != 32 || len(firstResponse.SyncResponse.Signature) != ed25519.SignatureSize {
		t.Fatalf("sync response lacks v2 endpoint/domain/digest authentication: %+v", firstResponse.SyncResponse)
	}
	requester.handleSyncResp(authenticatedGBCMessage(firstResponse))
	secondRequest := receiveChannelMessage(t, transports[0])
	if secondRequest.SyncRequest == nil || secondRequest.SyncRequest.PrefixHeight != 1 || secondRequest.SyncRequest.FromHeight != 2 || secondRequest.SyncRequest.TargetHeight != 2 {
		t.Fatalf("follow-up request lost the installed prefix: %+v", secondRequest.SyncRequest)
	}
	responder.handleSyncReq(authenticatedGBCMessage(secondRequest))
	secondResponse := receiveChannelMessage(t, transports[1])
	requester.handleSyncResp(authenticatedGBCMessage(secondResponse))
	if requester.log.Height() != 3 {
		t.Fatalf("requester next height=%d, want 3 after bounded catch-up", requester.log.Height())
	}

	// A correlated response is single-use. Replaying the first batch cannot
	// overwrite or re-apply the now-installed prefix.
	requester.handleSyncResp(authenticatedGBCMessage(firstResponse))
	if requester.log.Height() != 3 {
		t.Fatal("replayed sync response changed the committed prefix")
	}
}

func TestSyncResponseRejectsClaimedSenderWhenRemotePeerDiffers(t *testing.T) {
	_, requester, _, _, _, response, _ := prepareSyncPair(t)
	responseMessage := response
	responseMessage.SenderID = 0
	responseMessage.RemotePeerID = 2
	responseMessage.RemotePeerAuthenticated = true
	requester.handleSyncResp(responseMessage)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("sender/remote mismatch consumed sync state: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
}

func TestSyncResponseRejectsUnAuthenticatedRemotePeerClaim(t *testing.T) {
	if peerID, authenticated := requireAuthenticatedRemotePeer(Message{RemotePeerID: 17}); authenticated || peerID != 0 {
		t.Fatalf("unverified non-zero remote peer metadata was accepted: peer=%d authenticated=%v", peerID, authenticated)
	}
	_, requester, _, _, _, response, _ := prepareSyncPair(t)
	response.RemotePeerID = response.SenderID
	response.RemotePeerAuthenticated = false
	requester.handleSyncResp(response)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("unauthenticated remote peer metadata consumed sync state: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
}

func TestSyncResponseRejectsAuthenticationDomainTampering(t *testing.T) {
	_, requester, _, _, _, responseMessage, _ := prepareSyncPair(t)
	response := cloneSyncResponse(*responseMessage.SyncResponse)
	response.AuthenticationDomain.Epoch++
	requester.handleSyncResp(authenticatedGBCMessage(Message{
		Type: MsgSyncResp, SenderID: response.ResponderID, SyncResponse: &response,
	}))
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("authentication-domain tampering changed sync state: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
}

func TestOrdinaryCommittedRejectsPredecessorDomainAfterRotation(t *testing.T) {
	oldCommittee, oldDomain, registry, oldSigners := secureGBCFixture(t)
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, oldCommittee.MemberIDs, oldCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	newDomain := types.SigningDomain{DeploymentVersion: oldDomain.DeploymentVersion, ConfigID: nextCommittee.Version, Epoch: oldDomain.Epoch, Lane: GBCLane}
	newKey, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(0, newDomain, newKey.PublicKey); err != nil {
		t.Fatal(err)
	}
	newSigner, err := ebcrypto.NewEd25519ConsensusSigner(0, newDomain, newKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	transport := NewChannelTransportSet(4, 16)[0]
	node := newCertifiedSyncNode(t, 0, nextCommittee, newDomain, registry, newSigner, transport, 8)
	oldEntry := certifiedSyncEntry(t, oldDomain, 1, oldSigners)
	node.handleCommitted(authenticatedGBCMessage(Message{Type: MsgCommitted, SenderID: 0, Entry: oldEntry}))
	if node.log.Height() != 1 {
		t.Fatalf("ordinary predecessor-domain commit changed successor log height to %d", node.log.Height())
	}
	if _, exists := node.log.Retrieve(oldEntry.Height); exists {
		t.Fatal("ordinary predecessor-domain commit entered the successor log")
	}
}

func TestSyncRequestRejectsAuthenticatedOutsiderFromKnownCommitteeDomain(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	transports := NewChannelTransportSet(4, 64)
	responder := newCertifiedSyncNode(t, 0, committee, domain, registry, signers[0], transports[0], 8)
	entry := certifiedSyncEntry(t, domain, 1, signers)
	responder.mu.Lock()
	if err := responder.applyCommittedEntryLocked(entry); err != nil {
		responder.mu.Unlock()
		t.Fatal(err)
	}
	prefixDigest, ok := responder.log.PrefixDigest(0)
	responder.mu.Unlock()
	if !ok {
		t.Fatal("responder has no genesis prefix digest")
	}

	outsiderKeyPair, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(99, domain, outsiderKeyPair.PublicKey); err != nil {
		t.Fatal(err)
	}
	outsider, err := ebcrypto.NewEd25519ConsensusSigner(99, domain, outsiderKeyPair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	request := SyncRequest{
		RequestID:            bytes.Repeat([]byte{0x42}, 32),
		RequesterID:          99,
		TargetID:             0,
		FromHeight:           1,
		PrefixHeight:         0,
		TargetHeight:         1,
		PrefixDigest:         append([]byte(nil), prefixDigest[:]...),
		Domain:               domain,
		AuthenticationDomain: domain,
	}
	payload, err := syncRequestSigningBytes(request)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := outsider.Sign(types.SigningPurposeGBCSync, payload)
	if err != nil {
		t.Fatal(err)
	}
	request.Signature = append([]byte(nil), signature.Signature...)

	responder.handleSyncReq(Message{
		Type:                    MsgSyncReq,
		SenderID:                99,
		RemotePeerID:            99,
		RemotePeerAuthenticated: true,
		SyncRequest:             &request,
	})
	responder.mu.Lock()
	defer responder.mu.Unlock()
	if _, charged := responder.syncRateByRequester[99]; charged {
		t.Fatal("authenticated non-committee requester reached the sync service path")
	}
}

func TestSyncResponseRejectsRequestSigningPurpose(t *testing.T) {
	_, requester, _, _, _, responseMessage, signers := prepareSyncPair(t)
	response := responseMessage.SyncResponse
	payload, err := syncResponseSigningBytes(*response)
	if err != nil {
		t.Fatalf("response signing bytes: %v", err)
	}
	wrongPurposeSignature, err := signers[0].Sign(types.SigningPurposeGBCSync, payload)
	if err != nil {
		t.Fatalf("sign response with request purpose: %v", err)
	}
	response.Signature = append([]byte(nil), wrongPurposeSignature.Signature...)
	requester.handleSyncResp(responseMessage)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("request-purpose response signature consumed sync state: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
}

func TestSyncResponseVerifierRejectsSignatureOverNonCanonicalPayload(t *testing.T) {
	_, requester, _, _, requestMessage, responseMessage, signers := prepareSyncPair(t)
	response := cloneSyncResponse(*responseMessage.SyncResponse)
	forgedPayload := []byte("not-the-canonical-sync-response-transcript")
	signature, err := signers[0].Sign(types.SigningPurposeGBCSyncResponse, forgedPayload)
	if err != nil {
		t.Fatalf("sign forged response payload: %v", err)
	}
	response.Signature = append([]byte(nil), signature.Signature...)
	pending := pendingSyncRequest{peer: 0, request: cloneSyncRequest(*requestMessage.SyncRequest)}

	requester.mu.Lock()
	accepted := requester.verifySyncResponseLocked(0, response, pending, forgedPayload)
	requester.mu.Unlock()
	if accepted {
		t.Fatal("sync response verifier accepted a signature that did not cover the request/response transcript")
	}
}

func TestSyncRequestVerifierRejectsSignatureOverNonCanonicalPayload(t *testing.T) {
	responder, _, _, _, requestMessage, _, signers := prepareSyncPair(t)
	request := cloneSyncRequest(*requestMessage.SyncRequest)
	forgedPayload := []byte("not-the-canonical-sync-request-transcript")
	signature, err := signers[1].Sign(types.SigningPurposeGBCSync, forgedPayload)
	if err != nil {
		t.Fatalf("sign forged request payload: %v", err)
	}
	request.Signature = append([]byte(nil), signature.Signature...)

	responder.mu.Lock()
	accepted := responder.verifySyncRequestLocked(1, request, forgedPayload)
	responder.mu.Unlock()
	if accepted {
		t.Fatal("sync request verifier accepted a signature that did not cover the request transcript")
	}
}

func TestHistoricalSyncResponseRequiresSuccessorAuthenticationDomain(t *testing.T) {
	oldCommittee, oldDomain, registry, oldSigners := secureGBCFixture(t)
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, oldCommittee.MemberIDs, oldCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	newDomain := types.SigningDomain{DeploymentVersion: oldDomain.DeploymentVersion, ConfigID: nextCommittee.Version, Epoch: oldDomain.Epoch, Lane: GBCLane}
	newKey, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(0, newDomain, newKey.PublicKey); err != nil {
		t.Fatal(err)
	}
	newSigner, err := ebcrypto.NewEd25519ConsensusSigner(0, newDomain, newKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	newPeerKey, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(1, newDomain, newPeerKey.PublicKey); err != nil {
		t.Fatal(err)
	}
	newPeerSigner, err := ebcrypto.NewEd25519ConsensusSigner(1, newDomain, newPeerKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	transports := NewChannelTransportSet(4, 16)
	node := newCertifiedSyncNode(t, 0, nextCommittee, newDomain, registry, newSigner, transports[0], 8)
	node.mu.Lock()
	node.committeeHistory = []GBCCommitteeConfig{cloneCommitteeConfig(oldCommittee), cloneCommitteeConfig(nextCommittee)}
	prefixDigest, ok := node.log.PrefixDigest(0)
	if !ok {
		node.mu.Unlock()
		t.Fatal("node has no empty-prefix digest")
	}
	request := SyncRequest{
		RequestID: bytes.Repeat([]byte{0x31}, 32), RequesterID: node.config.NodeID, TargetID: 1,
		FromHeight: 1, PrefixHeight: 0, TargetHeight: 1, PrefixDigest: prefixDigest[:], Domain: oldDomain, AuthenticationDomain: newDomain,
	}
	pending := pendingSyncRequest{peer: 1, request: cloneSyncRequest(request)}
	response := SyncResponse{
		RequestID: append([]byte(nil), request.RequestID...), ResponseID: bytes.Repeat([]byte{0x32}, 32),
		ResponderID: 1, TargetID: node.config.NodeID, CommitteeVersion: oldCommittee.Version,
		Domain: oldDomain, AuthenticationDomain: newDomain, FromHeight: 1, PrefixHeight: 0, TargetHeight: 1,
		PrefixDigest: append([]byte(nil), request.PrefixDigest...), EntriesDigest: make([]byte, sha256.Size),
	}
	entriesDigest, err := syncEntriesDigest(response.Entries)
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	response.EntriesDigest = entriesDigest[:]
	payload, err := syncResponseSigningBytes(response)
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	liveSignature, err := newPeerSigner.Sign(types.SigningPurposeGBCSyncResponse, payload)
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	response.Signature = append([]byte(nil), liveSignature.Signature...)
	if !node.verifySyncResponseLocked(1, response, pending, payload) {
		node.mu.Unlock()
		t.Fatal("valid successor-authenticated predecessor-domain response was rejected")
	}
	oldSignature, err := oldSigners[1].Sign(types.SigningPurposeGBCSyncResponse, payload)
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	response.Signature = append([]byte(nil), oldSignature.Signature...)
	if node.verifySyncResponseLocked(1, response, pending, payload) {
		node.mu.Unlock()
		t.Fatal("predecessor-domain key authenticated a historical response after successor installation")
	}
	node.mu.Unlock()
}

func TestSyncResponseRejectsBadSignatureWithoutConsumingPending(t *testing.T) {
	_, requester, _, _, _, response, _ := prepareSyncPair(t)
	response.SyncResponse.Signature[0] ^= 0xff
	requester.handleSyncResp(response)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("bad response signature changed sync state: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
}

func TestSyncResponseRejectsEntrySubstitutionEvenWhenBatchIsResigned(t *testing.T) {
	_, requester, _, _, _, responseMessage, signers := prepareSyncPair(t)
	response := responseMessage.SyncResponse
	response.Entries[0].Payload = []byte("substituted-entry")
	resignSyncResponseForTest(t, response, signers[0])
	requester.handleSyncResp(responseMessage)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("substituted entry changed sync state: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
}

func TestInvalidSyncResponseDoesNotConsumePending(t *testing.T) {
	_, requester, _, _, _, responseMessage, signers := prepareSyncPair(t)
	response := responseMessage.SyncResponse
	response.TargetID = requester.config.NodeID + 99
	resignSyncResponseForTest(t, response, signers[0])
	requester.handleSyncResp(responseMessage)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("invalid response consumed pending request: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
}

func TestSyncResponseValidatesWholeBatchBeforeApplyingAnyEntry(t *testing.T) {
	_, requester, _, _, _, responseMessage, signers := prepareSyncPair(t)
	response := responseMessage.SyncResponse
	if len(response.Entries) != 2 {
		t.Fatalf("test fixture must produce a two-entry batch, got %d", len(response.Entries))
	}
	response.Entries[1].Payload = []byte("invalid-second-entry")
	resignSyncResponseForTest(t, response, signers[0])
	requester.handleSyncResp(responseMessage)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("partial sync batch applied before validating all entries: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
}

func TestSyncResponseApplyFailureIsAtomicAndRetainsPending(t *testing.T) {
	_, requester, _, _, _, responseMessage, _ := prepareSyncPair(t)
	// The semantic checks intentionally do not consume local commit locks. This
	// makes the second apply fail only after the first entry would otherwise have
	// been published, exposing a partial-batch transaction bug.
	conflictingCommitLock := sha256.Sum256([]byte("conflicting-local-commit-lock"))
	requester.mu.Lock()
	requester.signedDigests[voteRecordKey{Height: 2, View: 0, Phase: AttestationCommit}] = conflictingCommitLock
	requester.mu.Unlock()

	requester.handleSyncResp(responseMessage)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("apply-stage failure partially applied sync batch or consumed pending: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
}

type blockingSyncTransport struct {
	entered chan struct{}
	release chan struct{}
}

func (t *blockingSyncTransport) Send(uint64, Message) error {
	select {
	case <-t.entered:
	default:
		close(t.entered)
	}
	<-t.release
	return nil
}

func (*blockingSyncTransport) Broadcast(Message) error   { return nil }
func (*blockingSyncTransport) Receive() (Message, error) { return Message{}, nil }
func (*blockingSyncTransport) Close() error              { return nil }

func TestSyncResponseNetworkSendDoesNotHoldNodeLock(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	requestTransports := NewChannelTransportSet(4, 8)
	requester := newCertifiedSyncNode(t, 1, committee, domain, registry, signers[1], requestTransports[1], 8)
	requester.mu.Lock()
	requestMessage, ok := requester.buildSyncRequestLocked(0, 1)
	requester.mu.Unlock()
	if !ok {
		t.Fatal("failed to build authenticated sync request")
	}
	// This test invokes the handler directly instead of routing through a
	// ChannelTransport, so provide the same authenticated remote metadata that
	// a real transport would attach on delivery.
	requestMessage.RemotePeerID = 1
	requestMessage.RemotePeerAuthenticated = true

	blocking := &blockingSyncTransport{entered: make(chan struct{}), release: make(chan struct{})}
	responder := newCertifiedSyncNode(t, 0, committee, domain, registry, signers[0], blocking, 8)
	entry := certifiedSyncEntry(t, domain, 1, signers)
	responder.mu.Lock()
	if err := responder.applyCommittedEntryLocked(entry); err != nil {
		responder.mu.Unlock()
		t.Fatal(err)
	}
	responder.mu.Unlock()

	done := make(chan struct{})
	go func() {
		responder.handleSyncReq(requestMessage)
		close(done)
	}()
	select {
	case <-blocking.entered:
	case <-time.After(time.Second):
		t.Fatal("sync response never reached transport send")
	}
	lockAvailable := make(chan struct{})
	go func() {
		_, _ = responder.CommitteeConfig()
		close(lockAvailable)
	}()
	select {
	case <-lockAvailable:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("transport send retained the GBC node lock")
	}
	close(blocking.release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sync handler did not finish after transport release")
	}
}

func TestHistoricalSyncResponseAppendsMissingOldPrefixAfterSuccessorInstall(t *testing.T) {
	oldCommittee, oldDomain, registry, oldSigners := secureGBCFixture(t)
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, []uint64{4, 5, 6, 7}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	newDomain := types.SigningDomain{DeploymentVersion: oldDomain.DeploymentVersion, ConfigID: nextCommittee.Version, Epoch: oldDomain.Epoch, Lane: GBCLane}
	newSigners := make(map[uint64]ebcrypto.ConsensusSigner, len(nextCommittee.MemberIDs))
	for _, identityID := range nextCommittee.MemberIDs {
		keyPair, keyErr := ebcrypto.GenerateKeyPair()
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		if keyErr := registry.InstallGenesis(identityID, newDomain, keyPair.PublicKey); keyErr != nil {
			t.Fatal(keyErr)
		}
		signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(identityID, newDomain, keyPair.PrivateKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		newSigners[identityID] = signer
	}

	transports := NewChannelTransportSet(8, 16)
	// The node has already installed the successor committee, but its old
	// prefix is still missing locally. The old committee and its log binding
	// remain durable verification history only.
	node := newCertifiedSyncNode(t, 4, nextCommittee, newDomain, registry, newSigners[4], transports[4], 8)
	first := certifiedSyncEntry(t, oldDomain, 1, oldSigners)
	second := certifiedSyncEntry(t, oldDomain, 2, oldSigners)
	node.mu.Lock()
	node.committeeHistory = []GBCCommitteeConfig{cloneCommitteeConfig(oldCommittee), cloneCommitteeConfig(nextCommittee)}
	node.log.mu.Lock()
	node.log.committeeHistory[oldCommittee.Version] = logCommitteeBinding{
		numMembers: len(oldCommittee.MemberIDs), quorum: oldCommittee.Quorum, members: memberSet(oldCommittee.MemberIDs),
		verifier: certifiedAttestationVerifier(registry, oldDomain), lane: GBCLane,
	}
	node.log.mu.Unlock()
	prefixDigest, ok := node.log.PrefixDigest(0)
	if !ok {
		node.mu.Unlock()
		t.Fatal("successor node has no empty committed-prefix digest")
	}
	request := SyncRequest{
		RequestID: bytes.Repeat([]byte{0x81}, sha256.Size), RequesterID: node.config.NodeID, TargetID: 0,
		FromHeight: 1, PrefixHeight: 0, TargetHeight: 2, PrefixDigest: append([]byte(nil), prefixDigest[:]...), Domain: oldDomain, AuthenticationDomain: newDomain,
	}
	response := SyncResponse{
		RequestID: append([]byte(nil), request.RequestID...), ResponseID: bytes.Repeat([]byte{0x82}, sha256.Size),
		ResponderID: 5, TargetID: node.config.NodeID, CommitteeVersion: oldCommittee.Version, Domain: oldDomain, AuthenticationDomain: newDomain,
		FromHeight: 1, PrefixHeight: 0, TargetHeight: 2, PrefixDigest: append([]byte(nil), request.PrefixDigest...),
		Entries: []Entry{first, second},
	}
	entriesDigest, err := syncEntriesDigest(response.Entries)
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	response.EntriesDigest = append([]byte(nil), entriesDigest[:]...)
	payload, err := syncResponseSigningBytes(response)
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	signature, err := newSigners[5].Sign(types.SigningPurposeGBCSyncResponse, payload)
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	response.Signature = append([]byte(nil), signature.Signature...)
	requestKey := hex.EncodeToString(request.RequestID)
	node.pendingSync[requestKey] = pendingSyncRequest{peer: 5, request: cloneSyncRequest(request)}
	node.pendingSyncByPeer[5] = requestKey
	node.mu.Unlock()

	node.handleSyncResp(Message{
		Type: MsgSyncResp, SenderID: 5, RemotePeerID: 5, RemotePeerAuthenticated: true, SyncResponse: &response,
	})

	if got := node.log.Height(); got != 3 {
		t.Fatalf("historical response did not append the two missing old-prefix entries: next height=%d", got)
	}
	if got, ok := node.log.Retrieve(1); !ok || !sameEntry(got, first) {
		t.Fatalf("historical entry at height 1 was not installed exactly: ok=%v entry=%+v", ok, got)
	}
	if got, ok := node.log.Retrieve(2); !ok || !sameEntry(got, second) {
		t.Fatalf("historical entry at height 2 was not installed exactly: ok=%v entry=%+v", ok, got)
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	if len(node.pendingSync) != 0 || len(node.pendingSyncByPeer) != 0 {
		t.Fatalf("accepted historical response left correlation state live: pending=%d byPeer=%d", len(node.pendingSync), len(node.pendingSyncByPeer))
	}
	if node.committee == nil || node.committee.Version != nextCommittee.Version || node.config.NodeID != 4 {
		t.Fatalf("historical catch-up changed installed successor runtime: committee=%+v node=%d", node.committee, node.config.NodeID)
	}
}

type historicalSyncFixture struct {
	node            *Node
	oldDomain       types.SigningDomain
	oldMembers      GBCCommitteeConfig
	newMembers      GBCCommitteeConfig
	oldSigners      map[uint64]ebcrypto.ConsensusSigner
	successorSigner ebcrypto.ConsensusSigner
	response        SyncResponse
}

func prepareHistoricalSyncFixture(t *testing.T) historicalSyncFixture {
	t.Helper()
	oldCommittee, oldDomain, registry, oldSigners := secureGBCFixture(t)
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, []uint64{4, 5, 6, 7}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	newDomain := types.SigningDomain{DeploymentVersion: oldDomain.DeploymentVersion, ConfigID: nextCommittee.Version, Epoch: oldDomain.Epoch, Lane: GBCLane}
	newSigners := make(map[uint64]ebcrypto.ConsensusSigner, len(nextCommittee.MemberIDs))
	for _, identityID := range nextCommittee.MemberIDs {
		keyPair, keyErr := ebcrypto.GenerateKeyPair()
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		if keyErr := registry.InstallGenesis(identityID, newDomain, keyPair.PublicKey); keyErr != nil {
			t.Fatal(keyErr)
		}
		signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(identityID, newDomain, keyPair.PrivateKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		newSigners[identityID] = signer
	}

	transports := NewChannelTransportSet(8, 16)
	node := newCertifiedSyncNode(t, 4, nextCommittee, newDomain, registry, newSigners[4], transports[4], 8)
	first := certifiedSyncEntry(t, oldDomain, 1, oldSigners)
	second := certifiedSyncEntry(t, oldDomain, 2, oldSigners)
	node.mu.Lock()
	node.committeeHistory = []GBCCommitteeConfig{cloneCommitteeConfig(oldCommittee), cloneCommitteeConfig(nextCommittee)}
	node.log.mu.Lock()
	node.log.committeeHistory[oldCommittee.Version] = logCommitteeBinding{
		numMembers: len(oldCommittee.MemberIDs), quorum: oldCommittee.Quorum, members: memberSet(oldCommittee.MemberIDs),
		verifier: certifiedAttestationVerifier(registry, oldDomain), lane: GBCLane,
	}
	node.log.mu.Unlock()
	prefixDigest, ok := node.log.PrefixDigest(0)
	if !ok {
		node.mu.Unlock()
		t.Fatal("successor node has no empty committed-prefix digest")
	}
	request := SyncRequest{
		RequestID: bytes.Repeat([]byte{0x91}, sha256.Size), RequesterID: node.config.NodeID, TargetID: 0,
		FromHeight: 1, PrefixHeight: 0, TargetHeight: 2, PrefixDigest: append([]byte(nil), prefixDigest[:]...), Domain: oldDomain, AuthenticationDomain: newDomain,
	}
	response := SyncResponse{
		RequestID: append([]byte(nil), request.RequestID...), ResponseID: bytes.Repeat([]byte{0x92}, sha256.Size),
		ResponderID: 5, TargetID: node.config.NodeID, CommitteeVersion: oldCommittee.Version, Domain: oldDomain, AuthenticationDomain: newDomain,
		FromHeight: 1, PrefixHeight: 0, TargetHeight: 2, PrefixDigest: append([]byte(nil), request.PrefixDigest...),
		Entries: []Entry{first, second},
	}
	resignSyncResponseForTest(t, &response, newSigners[5])
	key := hex.EncodeToString(request.RequestID)
	node.pendingSync[key] = pendingSyncRequest{peer: 5, request: cloneSyncRequest(request)}
	node.pendingSyncByPeer[5] = key
	node.mu.Unlock()
	return historicalSyncFixture{node: node, oldDomain: oldDomain, oldMembers: oldCommittee, newMembers: nextCommittee, oldSigners: oldSigners, successorSigner: newSigners[5], response: response}
}

func assertHistoricalSyncRejected(t *testing.T, fixture historicalSyncFixture, response SyncResponse) {
	t.Helper()
	fixture.node.handleSyncResp(Message{Type: MsgSyncResp, SenderID: fixture.response.ResponderID, RemotePeerID: fixture.response.ResponderID, RemotePeerAuthenticated: true, SyncResponse: &response})
	if got := fixture.node.log.Height(); got != 1 {
		t.Fatalf("rejected historical response changed log height to %d", got)
	}
	fixture.node.mu.Lock()
	defer fixture.node.mu.Unlock()
	key := hex.EncodeToString(fixture.response.RequestID)
	if _, ok := fixture.node.pendingSync[key]; !ok || fixture.node.pendingSyncByPeer[fixture.response.ResponderID] != key {
		t.Fatalf("rejected historical response consumed pending correlation: pending=%d byPeer=%d", len(fixture.node.pendingSync), len(fixture.node.pendingSyncByPeer))
	}
	if fixture.node.committee == nil || fixture.node.committee.Version != fixture.newMembers.Version {
		t.Fatalf("rejected historical response changed installed successor: %+v", fixture.node.committee)
	}
}

func TestHistoricalSyncResponseRejectsDiscontinuousBatchWithoutMutation(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	response := cloneSyncResponse(fixture.response)
	response.Entries[1].Height++
	resignSyncResponseForTest(t, &response, fixture.successorSigner)
	assertHistoricalSyncRejected(t, fixture, response)
}

func TestHistoricalSyncResponseRejectsRotationWithoutMutation(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	response := cloneSyncResponse(fixture.response)
	response.Entries[0].Type = EntryCommitteeRotation
	response.Entries[0].Payload = []byte("successor-transition")
	resignSyncResponseForTest(t, &response, fixture.successorSigner)
	assertHistoricalSyncRejected(t, fixture, response)
}

func TestHistoricalSyncResponseRejectsNonImmediatePredecessorDomain(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	response := cloneSyncResponse(fixture.response)
	response.Domain.ConfigID = ^uint64(0)
	response.CommitteeVersion = response.Domain.ConfigID
	key := hex.EncodeToString(response.RequestID)
	fixture.node.mu.Lock()
	pending := fixture.node.pendingSync[key]
	pending.request.Domain = response.Domain
	fixture.node.pendingSync[key] = pending
	fixture.node.mu.Unlock()
	resignSyncResponseForTest(t, &response, fixture.successorSigner)
	assertHistoricalSyncRejected(t, fixture, response)
}

func TestHistoricalSyncSaveFailureDoesNotPublishOrConsumePending(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	store := newFailOnceNodeStateStore()
	fixture.node.mu.Lock()
	fixture.node.stateStore = store
	store.FailNextSave()
	fixture.node.mu.Unlock()

	response := cloneSyncResponse(fixture.response)
	fixture.node.handleSyncResp(Message{
		Type: MsgSyncResp, SenderID: response.ResponderID, RemotePeerID: response.ResponderID,
		RemotePeerAuthenticated: true, SyncResponse: &response,
	})
	if got := fixture.node.log.Height(); got != 1 {
		t.Fatalf("failed historical durable save advanced log height to %d", got)
	}
	fixture.node.mu.Lock()
	defer fixture.node.mu.Unlock()
	key := hex.EncodeToString(response.RequestID)
	if _, ok := fixture.node.pendingSync[key]; !ok || fixture.node.pendingSyncByPeer[response.ResponderID] != key {
		t.Fatalf("failed historical durable save consumed pending correlation: pending=%d byPeer=%d", len(fixture.node.pendingSync), len(fixture.node.pendingSyncByPeer))
	}
	if fixture.node.persistenceErr == nil {
		t.Fatal("failed historical durable save did not fence the node")
	}
}

func TestHistoricalSyncPendingPrefixFollowsUpAndCompletesExactRotation(t *testing.T) {
	oldCommittee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, []uint64{4, 5, 6, 7}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 17, ConfigID: oldCommittee.Version, Epoch: 4, Lane: GBCLane}
	newDomain := types.SigningDomain{DeploymentVersion: 17, ConfigID: nextCommittee.Version, Epoch: 4, Lane: GBCLane}
	prefixEntry := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 1, EntryPolicyUpdate, "pending-prefix")
	rotationRecord, err := NewCommitteeRotationRecord(oldCommittee, nextCommittee.MemberIDs, nextCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	rotationPayload, err := rotationRecord.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rotationEntry := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 2, EntryCommitteeRotation, string(rotationPayload))
	prefixHeight, prefixDigest, err := CommittedPrefixDigest([]Entry{prefixEntry})
	if err != nil {
		t.Fatal(err)
	}
	entryDigest := digestForEntry(rotationEntry)
	pending := &PendingHistoricalPrefixV1{
		FormatVersion:              pendingHistoricalPrefixV1Version,
		RotationEntry:              rotationEntry,
		EntryDigestHex:             hex.EncodeToString(entryDigest[:]),
		EntryHeight:                rotationEntry.Height,
		PredecessorHeight:          prefixHeight,
		PredecessorPrefixDigestHex: hex.EncodeToString(prefixDigest[:]),
		OldCommitteeVersion:        oldCommittee.Version,
		NewCommitteeVersion:        nextCommittee.Version,
		NewCommitteeDigestHex:      hex.EncodeToString(nextCommittee.GenesisDigest),
		PredecessorDomain:          oldDomain,
		SuccessorDomain:            newDomain,
	}
	if err := pending.Validate(); err != nil {
		t.Fatalf("build pending historical prefix: %v", err)
	}

	transports := NewChannelTransportSet(8, 16)
	node := NewNode(NodeConfig{
		NodeID: 4, DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch,
		Committee: &nextCommittee,
	}, transports[4])
	node.mu.Lock()
	node.committeeHistory = []GBCCommitteeConfig{cloneCommitteeConfig(oldCommittee), cloneCommitteeConfig(nextCommittee)}
	node.log.mu.Lock()
	node.log.committeeHistory[oldCommittee.Version] = logCommitteeBinding{
		numMembers: len(oldCommittee.MemberIDs), quorum: oldCommittee.Quorum, members: memberSet(oldCommittee.MemberIDs),
		verifier: defaultVerifyFunc, lane: GBCLane,
	}
	node.log.mu.Unlock()
	node.pendingHistoricalPrefix = pending
	requestMessage, ok := node.buildSyncRequestLocked(5, rotationEntry.Height)
	if !ok {
		node.mu.Unlock()
		t.Fatal("pending historical prefix did not build its initial request")
	}
	node.mu.Unlock()

	request := *requestMessage.SyncRequest
	makeResponse := func(request SyncRequest, responseID byte, entries ...Entry) SyncResponse {
		response := SyncResponse{
			RequestID: append([]byte(nil), request.RequestID...), ResponseID: bytes.Repeat([]byte{responseID}, sha256.Size),
			ResponderID: 5, TargetID: request.RequesterID, CommitteeVersion: oldCommittee.Version, Domain: oldDomain, AuthenticationDomain: request.AuthenticationDomain,
			FromHeight: request.FromHeight, PrefixHeight: request.PrefixHeight, TargetHeight: request.TargetHeight,
			PrefixDigest: append([]byte(nil), request.PrefixDigest...), Entries: entries,
		}
		entriesDigest, digestErr := syncEntriesDigest(response.Entries)
		if digestErr != nil {
			t.Fatalf("digest historical response: %v", digestErr)
		}
		response.EntriesDigest = append([]byte(nil), entriesDigest[:]...)
		payload, payloadErr := syncResponseSigningBytes(response)
		if payloadErr != nil {
			t.Fatalf("encode historical response: %v", payloadErr)
		}
		digest := sha256.Sum256(payload)
		response.Signature = defaultSignFunc(response.ResponderID)(digest)
		return response
	}

	firstResponse := makeResponse(request, 0xa1, prefixEntry)
	node.handleSyncResp(Message{Type: MsgSyncResp, SenderID: 5, RemotePeerID: 5, RemotePeerAuthenticated: true, SyncResponse: &firstResponse})
	if got := node.log.Height(); got != 2 {
		t.Fatalf("partial historical response did not append only the predecessor prefix: height=%d", got)
	}
	node.mu.Lock()
	if node.pendingHistoricalPrefix == nil || !samePendingHistoricalPrefix(node.pendingHistoricalPrefix, pending) {
		node.mu.Unlock()
		t.Fatal("partial historical response changed the pending rotation identity")
	}
	if len(node.pendingSync) != 1 {
		node.mu.Unlock()
		t.Fatalf("partial historical response did not retain one follow-up request: %d", len(node.pendingSync))
	}
	node.mu.Unlock()

	followUp := receiveChannelMessage(t, transports[5])
	if followUp.SyncRequest == nil || !followUp.SyncRequest.Domain.Equal(oldDomain) ||
		followUp.SyncRequest.FromHeight != rotationEntry.Height || followUp.SyncRequest.PrefixHeight != prefixHeight ||
		followUp.SyncRequest.TargetHeight != rotationEntry.Height {
		t.Fatalf("historical follow-up did not stay in the predecessor domain/boundary: %+v", followUp.SyncRequest)
	}
	secondResponse := makeResponse(*followUp.SyncRequest, 0xa2, rotationEntry)
	node.handleSyncResp(Message{Type: MsgSyncResp, SenderID: 5, RemotePeerID: 5, RemotePeerAuthenticated: true, SyncResponse: &secondResponse})
	if got := node.log.Height(); got != 3 {
		t.Fatalf("exact historical rotation did not complete the log: height=%d", got)
	}
	if got, ok := node.log.Retrieve(rotationEntry.Height); !ok || !sameEntry(got, rotationEntry) {
		t.Fatalf("exact historical rotation was not appended: ok=%v entry=%+v", ok, got)
	}
	node.mu.Lock()
	if node.pendingHistoricalPrefix != nil || len(node.pendingSync) != 0 || len(node.pendingSyncByPeer) != 0 {
		node.mu.Unlock()
		t.Fatalf("historical completion left pending state: prefix=%+v requests=%d peers=%d", node.pendingHistoricalPrefix, len(node.pendingSync), len(node.pendingSyncByPeer))
	}
	node.mu.Unlock()

	// The completed response is safe to replay at the transport boundary, but
	// no correlation remains and the committed prefix must stay unchanged.
	node.handleSyncResp(Message{Type: MsgSyncResp, SenderID: 5, RemotePeerID: 5, RemotePeerAuthenticated: true, SyncResponse: &secondResponse})
	if got := node.log.Height(); got != 3 {
		t.Fatalf("replayed completed historical response changed the log: height=%d", got)
	}
	assertNoChannelMessage(t, transports[5])
}
