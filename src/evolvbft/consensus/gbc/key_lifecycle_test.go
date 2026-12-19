package gbc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func secureGBCFixture(t *testing.T) (GBCCommitteeConfig, types.SigningDomain, *crypto.KeyRegistry, map[uint64]crypto.ConsensusSigner) {
	t.Helper()
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 7, ConfigID: committee.Version, Epoch: 9, Lane: GBCLane}
	registry := crypto.NewKeyRegistry(nil)
	publicKeys := make(map[uint64][]byte, 4)
	signers := make(map[uint64]crypto.ConsensusSigner, 4)
	for id := uint64(0); id < 4; id++ {
		keypair, err := crypto.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.InstallGenesis(id, domain, keypair.PublicKey); err != nil {
			t.Fatal(err)
		}
		signer, err := crypto.NewEd25519ConsensusSigner(id, domain, keypair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		signers[id] = signer
		publicKeys[id] = append([]byte(nil), keypair.PublicKey...)
	}
	if err := committee.SetPublicKeys(publicKeys); err != nil {
		t.Fatal(err)
	}
	return committee, domain, registry, signers
}

func TestCertifiedCommitteeRotationInstallsSuccessorDomainWithoutRawVerifierFallback(t *testing.T) {
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldCommittee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 17, ConfigID: oldCommittee.Version, Epoch: 4, Lane: GBCLane}
	registry := crypto.NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	oldSigners := make(map[uint64]crypto.ConsensusSigner, 4)
	oldPublicKeys := make(map[uint64][]byte, 4)
	for identityID := uint64(0); identityID < 4; identityID++ {
		publicKey, privateKey, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		if err := registry.InstallGenesis(identityID, oldDomain, publicKey); err != nil {
			t.Fatal(err)
		}
		signer, signerErr := crypto.NewEd25519ConsensusSigner(identityID, oldDomain, privateKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		oldSigners[identityID] = signer
		oldPublicKeys[identityID] = publicKey
	}
	if err := oldCommittee.SetPublicKeys(oldPublicKeys); err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, []uint64{0, 1, 2, 3}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	transitionDigest := append([]byte(nil), nextCommittee.GenesisDigest...)
	if len(transitionDigest) != sha256.Size {
		t.Fatalf("successor committee has no canonical transition digest: %d bytes", len(transitionDigest))
	}
	newDomain := types.SigningDomain{DeploymentVersion: 17, ConfigID: nextCommittee.Version, Epoch: 4, Lane: GBCLane}
	newPrivateKeys := make(map[uint64]ed25519.PrivateKey, 4)
	newSigners := make(map[uint64]crypto.ConsensusSigner, 4)
	newPublicKeys := make(map[uint64]ed25519.PublicKey, 4)
	epochKeys := make([]types.EpochKeyCertificate, 0, 4)
	recoveries := make([]types.RecoveryCertificate, 0, 1)
	stateSyncCertificates := make([]types.StateSyncCertificate, 0, 4)
	qcDigest := sha256.Sum256([]byte("old-configuration-authorization"))
	gbcAnchorDigest := sha256.Sum256([]byte("predecessor-gbc-anchor"))
	predecessorHeight, predecessorPrefixDigest, err := CommittedPrefixDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	commonSnapshot := sha256.Sum256([]byte("gbc-empty-prefix-snapshot"))
	applicationStateRoot := sha256.Sum256([]byte("gbc-application-state-root"))
	// This map is the fixture's independent durable transition authority.  It
	// is populated from the known predecessor/transition inputs before the
	// candidate certificate is consumed; the provider below never derives
	// authority from the candidate certificate itself.
	authorityContexts := make(map[uint64]types.StateSyncAuthorityContextV2, 4)
	for identityID := uint64(0); identityID < 4; identityID++ {
		newPublic, newPrivate, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		newPrivateKeys[identityID] = newPrivate
		newPublicKeys[identityID] = newPublic
		newSigner, signerErr := crypto.NewEd25519ConsensusSigner(identityID, newDomain, newPrivate)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		newSigners[identityID] = newSigner
		// Certified committee rotation consumes the strict production V2
		// envelope.  Keep legacy aliases empty so the certificate has one
		// canonical statement and cannot be interpreted through a conflicting
		// v1 payload by a downstream verifier.
		committedBlockHash := sha256.Sum256([]byte("gbc-predecessor-block"))
		requestID := sha256.Sum256([]byte(fmt.Sprintf("gbc-rotation-request-%d", identityID)))
		statement := types.StateSyncStatementV2{
			Version:                 types.StateSyncStatementV2Version,
			TransitionVersion:       nextCommittee.Version,
			OldDomain:               oldDomain,
			NewDomain:               newDomain,
			TransitionDigest:        append([]byte(nil), transitionDigest...),
			CommittedHeight:         predecessorHeight,
			CommittedBlockHash:      committedBlockHash[:],
			StateRoot:               append([]byte(nil), applicationStateRoot[:]...),
			SnapshotDigest:          append([]byte(nil), commonSnapshot[:]...),
			SnapshotStart:           0,
			SnapshotEnd:             predecessorHeight,
			PredecessorPrefixDigest: append([]byte(nil), predecessorPrefixDigest[:]...),
			TargetIdentity:          identityID,
			RequestID:               requestID[:],
		}
		authorityContexts[identityID] = types.StateSyncAuthorityContextV2{
			TransitionVersion:       nextCommittee.Version,
			OldConfigID:             oldCommittee.Version,
			NewConfigID:             nextCommittee.Version,
			OldDomain:               oldDomain,
			NewDomain:               newDomain,
			TransitionDigest:        append([]byte(nil), transitionDigest...),
			CommittedHeight:         predecessorHeight,
			CommittedBlockHash:      append([]byte(nil), committedBlockHash[:]...),
			StateRoot:               append([]byte(nil), applicationStateRoot[:]...),
			SnapshotStart:           0,
			SnapshotEnd:             predecessorHeight,
			SnapshotDigest:          append([]byte(nil), commonSnapshot[:]...),
			PredecessorPrefixDigest: append([]byte(nil), predecessorPrefixDigest[:]...),
			TargetIdentity:          identityID,
			RequestID:               append([]byte(nil), requestID[:]...),
			OldMembers:              append([]uint64(nil), oldCommittee.MemberIDs...),
			ExpectedQuorum:          oldCommittee.Quorum,
		}
		acknowledgementPayload, payloadErr := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
		if payloadErr != nil {
			t.Fatal(payloadErr)
		}
		acknowledgement, signErr := newSigner.Sign(types.SigningPurposeStateSyncAck, acknowledgementPayload)
		if signErr != nil {
			t.Fatal(signErr)
		}
		receipt, receiptErr := types.NewStateSyncReceiptV2(statement, acknowledgement, applicationStateRoot[:], commonSnapshot[:], true)
		if receiptErr != nil {
			t.Fatal(receiptErr)
		}
		witnessPayload, payloadErr := types.StateSyncStatementV2SigningBytes(statement)
		if payloadErr != nil {
			t.Fatal(payloadErr)
		}
		v2Signatures := make([]types.DomainSignature, 0, oldCommittee.Quorum)
		for signerID := uint64(0); signerID < uint64(oldCommittee.Quorum); signerID++ {
			signature, signErr := oldSigners[signerID].Sign(types.SigningPurposeStateSync, witnessPayload)
			if signErr != nil {
				t.Fatal(signErr)
			}
			v2Signatures = append(v2Signatures, signature)
		}
		stateSync := types.StateSyncCertificate{V2: &types.StateSyncCertificateV2{
			Statement: statement, Quorum: oldCommittee.Quorum,
			TargetAcknowledgement: acknowledgement, Signatures: v2Signatures, Receipt: receipt,
		}}
		stateSyncDigest := types.StateSyncCertificateDigest(stateSync)
		nonce := sha256.Sum256([]byte(fmt.Sprintf("rotation-nonce-%d", identityID)))
		epochKey := types.EpochKeyCertificate{
			IdentityID:            identityID,
			PublicKey:             newPublic,
			OldDomain:             oldDomain,
			NewDomain:             newDomain,
			RecoveryNonce:         nonce[:],
			StateSyncDigest:       stateSyncDigest[:],
			AuthorizationQCDigest: qcDigest[:],
			GBCDigest:             gbcAnchorDigest[:],
			IssuerKeyID:           "deployment-ca",
		}
		if identityID == 0 {
			oldKeyDigest := sha256.Sum256(oldPublicKeys[identityID])
			newKeyDigest := sha256.Sum256(newPublic)
			recovery := types.RecoveryCertificate{
				IdentityID:            identityID,
				OldDomain:             oldDomain,
				NewDomain:             newDomain,
				StateSyncDigest:       stateSyncDigest[:],
				OldKeyDigest:          oldKeyDigest[:],
				NewKeyDigest:          newKeyDigest[:],
				AuthorizationQCDigest: qcDigest[:],
				GBCDigest:             gbcAnchorDigest[:],
				RecoveryNonce:         nonce[:],
				IssuerKeyID:           "deployment-ca",
			}
			if err := types.SignRecoveryCertificate(&recovery, authorityPrivate); err != nil {
				t.Fatal(err)
			}
			recoveryDigest := types.RecoveryCertificateDigest(recovery)
			epochKey.RecoveryDigest = recoveryDigest[:]
			recoveries = append(recoveries, recovery)
		}
		if err := types.SignEpochKeyCertificate(&epochKey, authorityPrivate); err != nil {
			t.Fatal(err)
		}
		epochKeys = append(epochKeys, epochKey)
		stateSyncCertificates = append(stateSyncCertificates, stateSync)
	}
	divergentStateSync := append([]types.StateSyncCertificate(nil), stateSyncCertificates...)
	divergent := divergentStateSync[1]
	differentSnapshot := sha256.Sum256([]byte("different-successor-snapshot"))
	divergent.SnapshotDigest = differentSnapshot[:]
	divergentStateSync[1] = divergent
	if _, err := NewCertifiedCommitteeRotationRecord(oldCommittee, nextCommittee.MemberIDs, nextCommittee.Faults, newPublicKeys, predecessorHeight, predecessorPrefixDigest[:], epochKeys, recoveries, divergentStateSync); err == nil {
		t.Fatal("certified rotation accepted successor members with different snapshot digests")
	}
	record, err := NewCertifiedCommitteeRotationRecord(oldCommittee, nextCommittee.MemberIDs, nextCommittee.Faults, newPublicKeys, predecessorHeight, predecessorPrefixDigest[:], epochKeys, recoveries, stateSyncCertificates)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{
		Height: 1, View: 0, DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch,
		Type: EntryCommitteeRotation, Payload: payload, CommitteeVersion: oldCommittee.Version, Lane: GBCLane,
	}
	prepareDigest := digestForEntry(entry)
	for signerID := uint64(0); signerID < uint64(oldCommittee.Quorum); signerID++ {
		signature, signErr := oldSigners[signerID].Sign(types.SigningPurposeGBCPrepare, prepareDigest[:])
		if signErr != nil {
			t.Fatal(signErr)
		}
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: signature.Signature})
	}
	commitDigest := commitDigestForEntry(entry)
	for signerID := uint64(0); signerID < uint64(oldCommittee.Quorum); signerID++ {
		signature, signErr := oldSigners[signerID].Sign(types.SigningPurposeGBCCommit, commitDigest[:])
		if signErr != nil {
			t.Fatal(signErr)
		}
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{SignerID: signerID, Phase: AttestationCommit, Signature: signature.Signature})
	}
	provider := crypto.ConsensusSignerProviderFunc(func(identityID uint64, domain types.SigningDomain, expectedPublicKey ed25519.PublicKey) (crypto.ConsensusSigner, error) {
		signer := newSigners[identityID]
		if signer == nil || signer.Domain() != domain || !ed25519.PublicKey(signer.PublicKey()).Equal(expectedPublicKey) {
			return nil, fmt.Errorf("no matching successor signer")
		}
		return signer, nil
	})
	authorityProvider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		context, ok := authorityContexts[query.TargetIdentity]
		if !ok {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("no durable authority for target %d", query.TargetIdentity)
		}
		return cloneStateSyncAuthorityContext(context), nil
	})
	store := NewMemoryNodeStateStore()
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 0, DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch,
		ConsensusSigner: oldSigners[0], SuccessorSignerProvider: provider,
		KeyRegistry: registry, RequireCertifiedKeyLifecycle: true, Committee: &oldCommittee,
		StateSyncAuthorityProvider: authorityProvider,
	}, NewChannelTransportSet(4, 64)[0], store)
	if err != nil {
		t.Fatal(err)
	}

	// A Byzantine proposer can obtain no honest prepare vote for a rotation that
	// is internally well-signed but names a different predecessor prefix.  This
	// check must happen before recordSignedDigestLocked and must stage successor
	// keys only on a clone of the live registry.
	wrongPrefix := sha256.Sum256([]byte("forked-gbc-prefix"))
	wrongRecord := record
	wrongRecord.PredecessorPrefixDigestHex = hex.EncodeToString(wrongPrefix[:])
	wrongRecord.StateSyncCertificates = append([]types.StateSyncCertificate(nil), record.StateSyncCertificates...)
	wrongRecord.EpochKeyCertificates = append([]types.EpochKeyCertificate(nil), record.EpochKeyCertificates...)
	for index := range wrongRecord.StateSyncCertificates {
		certificate := wrongRecord.StateSyncCertificates[index]
		v2, v2Err := certificate.V2Certificate()
		if v2Err != nil {
			t.Fatal(v2Err)
		}
		v2.Statement.StateRoot = append([]byte(nil), wrongPrefix[:]...)
		v2.Statement.PredecessorPrefixDigest = append([]byte(nil), wrongPrefix[:]...)
		ackPayload, payloadErr := types.StateSyncStatementV2AcknowledgementSigningBytes(v2.Statement)
		if payloadErr != nil {
			t.Fatal(payloadErr)
		}
		acknowledgement, signErr := newSigners[uint64(index)].Sign(types.SigningPurposeStateSyncAck, ackPayload)
		if signErr != nil {
			t.Fatal(signErr)
		}
		v2.TargetAcknowledgement = acknowledgement
		v2.Receipt, v2Err = types.NewStateSyncReceiptV2(v2.Statement, acknowledgement, wrongPrefix[:], commonSnapshot[:], true)
		if v2Err != nil {
			t.Fatal(v2Err)
		}
		stateSyncPayload, payloadErr := types.StateSyncStatementV2SigningBytes(v2.Statement)
		if payloadErr != nil {
			t.Fatal(payloadErr)
		}
		v2.Signatures = nil
		for signerID := uint64(0); signerID < uint64(oldCommittee.Quorum); signerID++ {
			signature, signErr := oldSigners[signerID].Sign(types.SigningPurposeStateSync, stateSyncPayload)
			if signErr != nil {
				t.Fatal(signErr)
			}
			v2.Signatures = append(v2.Signatures, signature)
		}
		certificate = types.StateSyncCertificate{V2: &v2}
		wrongRecord.StateSyncCertificates[index] = certificate
		stateSyncDigest := types.StateSyncCertificateDigest(certificate)
		epochKey := wrongRecord.EpochKeyCertificates[index]
		epochKey.StateSyncDigest = append([]byte(nil), stateSyncDigest[:]...)
		if err := types.SignEpochKeyCertificate(&epochKey, authorityPrivate); err != nil {
			t.Fatal(err)
		}
		wrongRecord.EpochKeyCertificates[index] = epochKey
	}
	wrongPayload, err := wrongRecord.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	wrongEntry := Entry{
		Height: 1, View: 0, DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch,
		Type: EntryCommitteeRotation, Payload: wrongPayload, CommitteeVersion: oldCommittee.Version, Lane: GBCLane,
	}
	wrongPrepareDigest := digestForEntry(wrongEntry)
	wrongProposalSignature, err := oldSigners[1].Sign(types.SigningPurposeGBCPrepare, wrongPrepareDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	wrongEntry.Attestations = []Attestation{{SignerID: 1, Phase: AttestationPrepare, Signature: wrongProposalSignature.Signature}}
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: wrongEntry}))
	if len(node.signedDigests) != 0 || len(node.pending) != 0 {
		t.Fatal("node signed or staged a rotation whose predecessor prefix does not match its committed log")
	}
	for identityID := uint64(0); identityID < 4; identityID++ {
		if registry.State(identityID, newDomain) != types.KeyStateUnknown {
			t.Fatalf("rejected rotation partially staged successor key for identity %d", identityID)
		}
	}
	if registry.State(0, oldDomain) != types.KeyStateInstalledVoting || registry.IsExposed(0, oldDomain) {
		t.Fatal("rejected recovered-member rotation mutated the live predecessor lifecycle")
	}

	node.mu.Lock()
	err = node.applyCommittedEntryLocked(entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatalf("install certified rotation: %v", err)
	}
	if committee, ok := node.CommitteeConfig(); !ok || committee.Version != nextCommittee.Version {
		t.Fatalf("successor committee was not installed: %+v", committee)
	}
	for identityID := uint64(0); identityID < 4; identityID++ {
		if registry.CanVote(identityID, oldDomain) || !registry.CanVote(identityID, newDomain) {
			t.Fatalf("identity %d has incorrect old/new voting state", identityID)
		}
	}
	if !registry.IsExposed(0, oldDomain) {
		t.Fatal("recovered member was not charged to the cumulative old-domain exposure set")
	}

	// A raw Ed25519 signature over the entry digest is no longer accepted after
	// rotation; the current log verifier remains bound to DomainSigningBytes.
	probe := Entry{Height: 2, View: 0, DeploymentVersion: newDomain.DeploymentVersion, Epoch: newDomain.Epoch, Type: EntryCheckpoint, Payload: []byte("probe"), CommitteeVersion: nextCommittee.Version, Lane: GBCLane}
	probeDigest := digestForEntry(probe)
	for signerID := uint64(0); signerID < uint64(nextCommittee.Quorum); signerID++ {
		probe.Attestations = append(probe.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: ed25519.Sign(newPrivateKeys[signerID], probeDigest[:])})
	}
	if err := node.log.VerifyPreparedEntry(probe); err == nil {
		t.Fatal("committee rotation downgraded to a raw public-key verifier")
	}

	// Restart reconstructs the certified key transition from the committed
	// rotation payload; it does not silently return to the genesis committee.
	restartRegistry := crypto.NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	for identityID := uint64(0); identityID < 4; identityID++ {
		if err := restartRegistry.InstallGenesis(identityID, oldDomain, oldPublicKeys[identityID]); err != nil {
			t.Fatal(err)
		}
	}
	restarted, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 0, DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch,
		ConsensusSigner: oldSigners[0], SuccessorSignerProvider: provider,
		KeyRegistry: restartRegistry, RequireCertifiedKeyLifecycle: true, Committee: &oldCommittee,
		StateSyncAuthorityProvider: authorityProvider,
	}, NewChannelTransportSet(4, 64)[0], store)
	if err != nil {
		t.Fatalf("restart certified rotation: %v", err)
	}
	if committee, ok := restarted.CommitteeConfig(); !ok || committee.Version != nextCommittee.Version || !restartRegistry.CanVote(0, newDomain) {
		t.Fatalf("restart did not recover the successor security domain: %+v", committee)
	}
	// A certified local member cannot silently install a rotated committee with
	// no domain-specific successor signer.  Restart must fail closed rather
	// than retain the predecessor key and appear voting-ready.
	missingProviderRegistry := crypto.NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	for identityID := uint64(0); identityID < 4; identityID++ {
		if err := missingProviderRegistry.InstallGenesis(identityID, oldDomain, oldPublicKeys[identityID]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 0, DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch,
		ConsensusSigner: oldSigners[0], SuccessorSignerProvider: nil,
		KeyRegistry: missingProviderRegistry, RequireCertifiedKeyLifecycle: true, Committee: &oldCommittee,
		StateSyncAuthorityProvider: authorityProvider,
	}, NewChannelTransportSet(4, 64)[0], store); err == nil {
		t.Fatal("certified rotation without a successor signer provider must fail closed")
	}
}

func signedSecureGBCEntry(t *testing.T, signer crypto.ConsensusSigner, payload string) Entry {
	t.Helper()
	domain := signer.Domain()
	entry := Entry{
		Height:            1,
		View:              0,
		DeploymentVersion: domain.DeploymentVersion,
		Epoch:             domain.Epoch,
		Type:              EntryPolicyUpdate,
		Payload:           []byte(payload),
		CommitteeVersion:  domain.ConfigID,
		Lane:              domain.Lane,
	}
	digest := digestForEntry(entry)
	domainSignature, err := signer.Sign(types.SigningPurposeGBCPrepare, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	entry.Attestations = []Attestation{{SignerID: signer.IdentityID(), Phase: AttestationPrepare, Signature: domainSignature.Signature}}
	return entry
}

func TestCertifiedGBCRejectsRetainedCuredAttestation(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	transports := NewChannelTransportSet(4, 64)
	node, err := newNode(NodeConfig{
		NodeID:                       0,
		DeploymentVersion:            domain.DeploymentVersion,
		ConsensusSigner:              signers[0],
		KeyRegistry:                  registry,
		RequireCertifiedKeyLifecycle: true,
		Committee:                    &committee,
		Epoch:                        domain.Epoch,
	}, transports[0], nil)
	if err != nil {
		t.Fatal(err)
	}

	proposal := signedSecureGBCEntry(t, signers[1], "certified-proposal")
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: proposal}))
	if node.pending[1] == nil || len(node.pending[1].attestations) != 2 {
		t.Fatalf("secure proposal did not create the expected pending prepare set")
	}
	if err := registry.MarkCompromised(2, domain); err != nil {
		t.Fatal(err)
	}
	if err := registry.ReleaseToCured(2, domain); err != nil {
		t.Fatal(err)
	}
	digest := digestForEntry(proposal)
	retained, err := signers[2].Sign(types.SigningPurposeGBCPrepare, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	node.handleAttest(authenticatedGBCMessage(Message{
		Type:     MsgAttest,
		SenderID: 2,
		Entry: Entry{
			Height:            proposal.Height,
			View:              proposal.View,
			DeploymentVersion: proposal.DeploymentVersion,
			Epoch:             proposal.Epoch,
			CommitteeVersion:  proposal.CommitteeVersion,
			Lane:              proposal.Lane,
		},
		Attestation: Attestation{SignerID: 2, Phase: AttestationPrepare, Signature: retained.Signature},
	}))
	if len(node.pending[1].attestations) != 2 {
		t.Fatal("a retained key from a cured non-voting member entered the prepare quorum")
	}
}

func TestCertifiedGBCRejectsMissingOrWrongDomainContext(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	transports := NewChannelTransportSet(4, 64)
	if _, err := newNode(NodeConfig{
		NodeID:                       0,
		DeploymentVersion:            domain.DeploymentVersion,
		RequireCertifiedKeyLifecycle: true,
		Committee:                    &committee,
		Epoch:                        domain.Epoch,
	}, transports[0], nil); err == nil {
		t.Fatal("certified GBC silently started without signer and key registry")
	}

	node, err := newNode(NodeConfig{
		NodeID:                       0,
		DeploymentVersion:            domain.DeploymentVersion,
		ConsensusSigner:              signers[0],
		KeyRegistry:                  registry,
		RequireCertifiedKeyLifecycle: true,
		Committee:                    &committee,
		Epoch:                        domain.Epoch,
	}, transports[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	wrong := signedSecureGBCEntry(t, signers[1], "wrong-deployment")
	wrong.DeploymentVersion++
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: wrong}))
	if len(node.pending) != 0 {
		t.Fatal("GBC accepted a proposal replayed into another deployment")
	}
}
