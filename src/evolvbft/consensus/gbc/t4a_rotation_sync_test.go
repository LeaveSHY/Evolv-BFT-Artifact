package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func t4aCertifiedRotationBundle(t *testing.T, stateRoot, predecessorPrefix []byte) (CommitteeRotationRecord, GBCCommitteeConfig, GBCCommitteeConfig, types.SigningDomain, types.SigningDomain, []byte) {
	t.Helper()
	oldCommittee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, oldCommittee.MemberIDs, oldCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 41, ConfigID: oldCommittee.Version, Epoch: 3, Lane: GBCLane}
	newDomain := types.SigningDomain{DeploymentVersion: 41, ConfigID: nextCommittee.Version, Epoch: 3, Lane: GBCLane}
	snapshotDigest := sha256.Sum256([]byte("t4a-shared-snapshot"))
	transitionDigest := append([]byte(nil), nextCommittee.GenesisDigest...)
	if len(transitionDigest) != sha256.Size {
		t.Fatalf("successor committee has no canonical transition digest: %d bytes", len(transitionDigest))
	}
	publicKeys := make(map[uint64]ed25519.PublicKey, len(nextCommittee.MemberIDs))
	epochKeys := make([]types.EpochKeyCertificate, 0, len(nextCommittee.MemberIDs))
	stateSyncCertificates := make([]types.StateSyncCertificate, 0, len(nextCommittee.MemberIDs))
	for _, identityID := range nextCommittee.MemberIDs {
		publicKey, _, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		publicKeys[identityID] = append(ed25519.PublicKey(nil), publicKey...)
		requestID := sha256.Sum256([]byte(fmt.Sprintf("t4a-rotation-request-%d", identityID)))
		blockHash := sha256.Sum256([]byte(fmt.Sprintf("t4a-rotation-block-%d", identityID)))
		statement := types.StateSyncStatementV2{
			Version:                 types.StateSyncStatementV2Version,
			TransitionVersion:       nextCommittee.Version,
			OldDomain:               oldDomain,
			NewDomain:               newDomain,
			TransitionDigest:        transitionDigest,
			CommittedHeight:         0,
			CommittedBlockHash:      blockHash[:],
			StateRoot:               append([]byte(nil), stateRoot...),
			SnapshotDigest:          snapshotDigest[:],
			PredecessorPrefixDigest: append([]byte(nil), predecessorPrefix...),
			TargetIdentity:          identityID,
			RequestID:               requestID[:],
		}
		acknowledgement := types.DomainSignature{
			SignerID: identityID, Domain: newDomain, Purpose: types.SigningPurposeStateSyncAck,
			Signature: bytes.Repeat([]byte{byte(identityID + 1)}, ed25519.SignatureSize),
		}
		receipt, receiptErr := types.NewStateSyncReceiptV2(statement, acknowledgement, stateRoot, snapshotDigest[:], true)
		if receiptErr != nil {
			t.Fatal(receiptErr)
		}
		witnesses := make([]types.DomainSignature, 0, oldCommittee.Quorum)
		for signerID := uint64(0); signerID < uint64(oldCommittee.Quorum); signerID++ {
			witnesses = append(witnesses, types.DomainSignature{
				SignerID: signerID, Domain: oldDomain, Purpose: types.SigningPurposeStateSync, Signature: []byte{byte(signerID + 1)},
			})
		}
		certificate := types.StateSyncCertificate{V2: &types.StateSyncCertificateV2{
			Statement: statement, Quorum: oldCommittee.Quorum, TargetAcknowledgement: acknowledgement,
			Signatures: witnesses, Receipt: receipt,
		}}
		stateSyncCertificates = append(stateSyncCertificates, certificate)
		stateSyncDigest := types.StateSyncCertificateDigest(certificate)
		nonce := bytes.Repeat([]byte{byte(0x20 + identityID)}, 16)
		epochKeys = append(epochKeys, types.EpochKeyCertificate{
			IdentityID: identityID, PublicKey: publicKey, OldDomain: oldDomain, NewDomain: newDomain,
			RecoveryNonce: nonce, StateSyncDigest: stateSyncDigest[:],
			AuthorizationQCDigest: sha256DigestBytes("t4a-authorization-qc"), GBCDigest: sha256DigestBytes("t4a-gbc-anchor"),
		})
	}
	record, err := NewCertifiedCommitteeRotationRecord(oldCommittee, nextCommittee.MemberIDs, nextCommittee.Faults, publicKeys, 0, predecessorPrefix, epochKeys, nil, stateSyncCertificates)
	if err != nil {
		t.Fatal(err)
	}
	return record, oldCommittee, nextCommittee, oldDomain, newDomain, snapshotDigest[:]
}

func sha256DigestBytes(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

func TestT4ARotationBindsV2PredecessorPrefixNotApplicationRoot(t *testing.T) {
	stateRoot := sha256DigestBytes("t4a-application-state-root")
	predecessorPrefix := sha256DigestBytes("t4a-gbc-prefix")
	if bytes.Equal(stateRoot, predecessorPrefix) {
		t.Fatal("test roots must exercise distinct application and GBC namespaces")
	}
	record, oldCommittee, nextCommittee, _, _, snapshotDigest := t4aCertifiedRotationBundle(t, stateRoot, predecessorPrefix)
	if err := record.validateCertifiedBundle(oldCommittee.Version); err != nil {
		t.Fatalf("valid V2 rotation with distinct roots was rejected: %v", err)
	}

	wrong := record
	wrong.StateSyncCertificates = append([]types.StateSyncCertificate(nil), record.StateSyncCertificates...)
	wrong.EpochKeyCertificates = append([]types.EpochKeyCertificate(nil), record.EpochKeyCertificates...)
	wrongPrefix := sha256DigestBytes("t4a-wrong-gbc-prefix")
	certificate := wrong.StateSyncCertificates[0]
	v2 := *certificate.V2
	v2.Statement.PredecessorPrefixDigest = append([]byte(nil), wrongPrefix...)
	receipt, err := types.NewStateSyncReceiptV2(v2.Statement, v2.TargetAcknowledgement, stateRoot, snapshotDigest, true)
	if err != nil {
		t.Fatal(err)
	}
	v2.Receipt = receipt
	certificate = types.StateSyncCertificate{V2: &v2}
	wrong.StateSyncCertificates[0] = certificate
	stateSyncDigest := types.StateSyncCertificateDigest(certificate)
	wrong.EpochKeyCertificates[0].StateSyncDigest = append([]byte(nil), stateSyncDigest[:]...)

	if _, err := NewCertifiedCommitteeRotationRecord(oldCommittee, nextCommittee.MemberIDs, nextCommittee.Faults, publicKeysFromRotationRecord(t, record), 0, predecessorPrefix, wrong.EpochKeyCertificates, nil, wrong.StateSyncCertificates); err == nil {
		t.Fatal("rotation accepted a certificate whose only GBC prefix field was replaced")
	}
}

func publicKeysFromRotationRecord(t *testing.T, record CommitteeRotationRecord) map[uint64]ed25519.PublicKey {
	t.Helper()
	publicKeys := make(map[uint64]ed25519.PublicKey, len(record.PublicKeys))
	for _, recordKey := range record.PublicKeys {
		decoded, err := hex.DecodeString(recordKey.PublicKeyHex)
		if err != nil {
			t.Fatal(err)
		}
		publicKeys[recordKey.NodeID] = ed25519.PublicKey(decoded)
	}
	return publicKeys
}

func TestT4ASyncHistoricalResponseUsesSuccessorAuthenticationDomain(t *testing.T) {
	oldCommittee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, []uint64{4, 5, 6, 7}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 43, ConfigID: oldCommittee.Version, Epoch: 5, Lane: GBCLane}
	newDomain := types.SigningDomain{DeploymentVersion: 43, ConfigID: nextCommittee.Version, Epoch: 5, Lane: GBCLane}
	registry := ebcrypto.NewKeyRegistry(nil)
	oldSigners := make(map[uint64]ebcrypto.ConsensusSigner, len(oldCommittee.MemberIDs))
	for _, identityID := range oldCommittee.MemberIDs {
		keyPair, keyErr := ebcrypto.GenerateKeyPair()
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		if err := registry.InstallGenesis(identityID, oldDomain, keyPair.PublicKey); err != nil {
			t.Fatal(err)
		}
		signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(identityID, oldDomain, keyPair.PrivateKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		oldSigners[identityID] = signer
	}
	newPublicKeys := make(map[uint64][]byte, len(nextCommittee.MemberIDs))
	newSigners := make(map[uint64]ebcrypto.ConsensusSigner, len(nextCommittee.MemberIDs))
	for _, identityID := range nextCommittee.MemberIDs {
		keyPair, keyErr := ebcrypto.GenerateKeyPair()
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		if err := registry.InstallGenesis(identityID, newDomain, keyPair.PublicKey); err != nil {
			t.Fatal(err)
		}
		signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(identityID, newDomain, keyPair.PrivateKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		newSigners[identityID] = signer
		newPublicKeys[identityID] = append([]byte(nil), keyPair.PublicKey...)
	}
	if err := nextCommittee.SetPublicKeys(newPublicKeys); err != nil {
		t.Fatal(err)
	}
	transports := NewChannelTransportSet(8, 16)
	node := newCertifiedSyncNode(t, 4, nextCommittee, newDomain, registry, newSigners[4], transports[4], 8)
	node.mu.Lock()
	node.committeeHistory = []GBCCommitteeConfig{cloneCommitteeConfig(oldCommittee), cloneCommitteeConfig(nextCommittee)}
	node.log.mu.Lock()
	node.log.committeeHistory[oldCommittee.Version] = logCommitteeBinding{
		numMembers: len(oldCommittee.MemberIDs), quorum: oldCommittee.Quorum, members: memberSet(oldCommittee.MemberIDs),
		verifier: certifiedAttestationVerifier(registry, oldDomain), lane: GBCLane,
	}
	node.log.mu.Unlock()
	requestID := sha256DigestBytes("t4a-sync-request")
	prefixDigest, ok := node.log.PrefixDigest(0)
	if !ok {
		node.mu.Unlock()
		t.Fatal("current node has no empty-prefix digest")
	}
	request := SyncRequest{
		RequestID: requestID, RequesterID: node.config.NodeID, TargetID: 5, FromHeight: 1, PrefixHeight: 0,
		TargetHeight: 1, PrefixDigest: prefixDigest[:], Domain: oldDomain, AuthenticationDomain: newDomain,
	}
	pending := pendingSyncRequest{peer: 5, request: cloneSyncRequest(request)}
	entry := Entry{Height: 1, DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch, Type: EntryCheckpoint, Payload: []byte("historical-entry"), CommitteeVersion: oldCommittee.Version, Lane: GBCLane}
	response := SyncResponse{
		RequestID: requestID, ResponseID: sha256DigestBytes("t4a-sync-response"), ResponderID: 5, TargetID: node.config.NodeID,
		CommitteeVersion: oldDomain.ConfigID, Domain: oldDomain, AuthenticationDomain: newDomain, FromHeight: 1, PrefixHeight: 0, TargetHeight: 1,
		PrefixDigest: append([]byte(nil), request.PrefixDigest...), Entries: []Entry{entry}, EntriesDigest: make([]byte, sha256.Size),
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
	signature, err := newSigners[5].Sign(types.SigningPurposeGBCSyncResponse, payload)
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	response.Signature = append([]byte(nil), signature.Signature...)
	if !node.verifySyncResponseLocked(5, response, pending, payload) {
		node.mu.Unlock()
		t.Fatal("valid response from the successor authentication committee was rejected")
	}

	key := hexEncodeT4A(requestID)
	node.pendingSync[key] = pending
	node.pendingSyncByPeer[5] = key
	badResponse := cloneSyncResponse(response)
	// The predecessor key remains useful for entry certificates but must not
	// authenticate a historical response envelope after successor installation.
	badSignature, err := oldSigners[0].Sign(types.SigningPurposeGBCSyncResponse, payload)
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	badResponse.Signature = append([]byte(nil), badSignature.Signature...)
	node.mu.Unlock()
	node.handleSyncResp(Message{Type: MsgSyncResp, SenderID: 5, RemotePeerID: 5, RemotePeerAuthenticated: true, SyncResponse: &badResponse})
	node.mu.Lock()
	defer node.mu.Unlock()
	if _, stillPending := node.pendingSync[key]; !stillPending {
		t.Fatal("invalid historical-domain response consumed the pending request")
	}
}

func TestT4ARotationInvalidatesPredecessorPendingSyncBeforeSuccessorInstall(t *testing.T) {
	oldCommittee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, []uint64{4, 5, 6, 7}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	transports := NewChannelTransportSet(8, 16)
	node := NewNode(NodeConfig{NodeID: 4, Committee: &oldCommittee}, transports[4])
	requestID := bytes.Repeat([]byte{0x71}, sha256.Size)
	prefixDigest, ok := node.log.PrefixDigest(0)
	if !ok {
		t.Fatal("node has no genesis prefix digest")
	}
	request := SyncRequest{
		RequestID: requestID, RequesterID: node.config.NodeID, TargetID: 0,
		FromHeight: 1, PrefixHeight: 0, TargetHeight: 1,
		PrefixDigest: prefixDigest[:], Domain: gbcSigningDomain(node.config), AuthenticationDomain: gbcSigningDomain(node.config),
	}
	node.mu.Lock()
	node.pendingSync[hex.EncodeToString(requestID)] = pendingSyncRequest{peer: 0, request: cloneSyncRequest(request)}
	node.pendingSyncByPeer[0] = hex.EncodeToString(requestID)
	if err := node.installCommitteeLocked(nextCommittee); err != nil {
		node.mu.Unlock()
		t.Fatalf("install successor committee: %v", err)
	}
	if len(node.pendingSync) != 0 || len(node.pendingSyncByPeer) != 0 {
		node.mu.Unlock()
		t.Fatalf("predecessor pending sync survived rotation: pending=%d byPeer=%d", len(node.pendingSync), len(node.pendingSyncByPeer))
	}
	node.mu.Unlock()

	// An old response arriving after the rotation must not find a live request
	// and must not consume or append against the successor prefix.
	oldResponse := SyncResponse{
		RequestID: requestID, ResponseID: bytes.Repeat([]byte{0x72}, sha256.Size),
		ResponderID: 0, TargetID: node.config.NodeID, CommitteeVersion: oldCommittee.Version,
		Domain: gbcSigningDomain(NodeConfig{Committee: &oldCommittee}), AuthenticationDomain: gbcSigningDomain(NodeConfig{Committee: &oldCommittee}), FromHeight: 1,
		PrefixHeight: 0, TargetHeight: 1, PrefixDigest: append([]byte(nil), prefixDigest[:]...),
		EntriesDigest: bytes.Repeat([]byte{0x73}, sha256.Size), Signature: []byte{1},
	}
	node.handleSyncResp(Message{Type: MsgSyncResp, SenderID: 0, RemotePeerID: 0, RemotePeerAuthenticated: true, SyncResponse: &oldResponse})
	if node.log.Height() != 1 {
		t.Fatalf("stale predecessor response changed successor prefix: height=%d", node.log.Height())
	}
	if node.committee == nil || node.committee.Version != nextCommittee.Version {
		t.Fatalf("successor committee was not retained after stale response: %+v", node.committee)
	}
}

func hexEncodeT4A(value []byte) string {
	return hex.EncodeToString(value)
}
