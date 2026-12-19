package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

func testTimeoutSignature(vote *types.TimeoutVote) []byte {
	bytesToSign := types.GBCTimeoutSigningBytes(vote.MetadataHeight, vote.View, vote.Epoch, vote.ConfigID, vote.Lane, vote.PreparedHeight, vote.PreparedView, vote.PreparedDigest)
	digest := sha256.Sum256(bytesToSign)
	return pseudoSignature(vote.VoterID, digest)
}

func TestGenesisAndRotatedGBCCommitteeCertificates(t *testing.T) {
	genesis, err := NewGenesisCommitteeConfig([]uint64{101, 102, 103, 104, 105, 106, 107}, 2)
	if err != nil {
		t.Fatalf("genesis committee rejected: %v", err)
	}
	if genesis.IsDataPlaneDerived([]uint64{101, 102, 103, 104}) {
		t.Fatal("GBC committee must not be defined as the four data-plane leaders")
	}
	nextMembers := []uint64{101, 102, 103, 104, 105, 106, 108}
	injected := genesis.GenesisCertificate()
	injected.TargetCommitteeVersion = genesis.Version + 1
	injected.TargetCommitteeDigest = committeeDigest(nextMembers, 2)
	if _, err := RotateCommittee(genesis, nextMembers, 2, injected); err == nil {
		t.Fatal("genesis certificate target-field injection authorized a rotation")
	}
	record, err := NewCommitteeRotationRecord(genesis, nextMembers, 2, nil)
	if err != nil {
		t.Fatalf("rotation record: %v", err)
	}
	payload, err := record.Marshal()
	if err != nil {
		t.Fatalf("marshal rotation record: %v", err)
	}
	entry := Entry{Height: 2, View: 0, Type: EntryCommitteeRotation, Payload: payload, CommitteeVersion: genesis.Version, Lane: GBCLane}
	digest := commitDigestForEntry(entry)
	payloadDigest := sha256.Sum256(payload)
	cert := GBCCommitCertificate{
		CommitteeVersion: genesis.Version, MetadataHeight: entry.Height, MetadataView: entry.View,
		EntryType: string(entry.Type), Payload: payload, Lane: GBCLane, Digest: digest[:], PayloadDigest: payloadDigest[:],
		Signers: append([]uint64(nil), genesis.MemberIDs[:genesis.Quorum]...), Quorum: genesis.Quorum,
		TargetCommitteeVersion: record.TargetVersion, TargetCommitteeDigest: committeeDigest(nextMembers, 2),
	}
	next, err := RotateCommittee(genesis, nextMembers, 2, cert)
	if err != nil {
		t.Fatalf("old-GBC-certified rotation rejected: %v", err)
	}
	if next.Version != genesis.Version+1 || next.Quorum != 5 {
		t.Fatalf("unexpected rotated committee: %+v", next)
	}
	if _, err := RotateCommittee(genesis, []uint64{101, 102, 103}, 1, cert); err == nil {
		t.Fatal("rotation to a committee below 3f+1 must be rejected")
	}
}

func TestCommitteeDigestBindsFullFaultBudget(t *testing.T) {
	members := []uint64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	left := committeeDigest(members, 1)
	right := committeeDigest(members, 257)
	if bytes.Equal(left, right) {
		t.Fatal("committee digest truncated the fault budget to one byte")
	}
}

func TestGenesisCertificateBindsCanonicalDigest(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{101, 102, 103, 104}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	cert := committee.GenesisCertificate()
	if !committee.ValidCertificate(cert) {
		t.Fatal("canonical genesis certificate was rejected")
	}
	cert.Digest = []byte("forged-genesis")
	if committee.ValidCertificate(cert) {
		t.Fatal("genesis certificate with a forged committee digest was accepted")
	}
}

func TestEnlargedGBCCommitteeUsesNMinusFQuorumAndIndependentTargetID(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{101, 102, 103, 104, 105, 106, 107, 108}, 2)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	if committee.Quorum != 6 {
		t.Fatalf("enlarged committee must use n-f quorum, got %d", committee.Quorum)
	}
	cert := GBCCommitCertificate{
		CommitteeVersion: committee.Version,
		MetadataHeight:   9,
		ConfigID:         77,
		Lane:             GBCLane,
		Digest:           []byte("membership-config-77"),
		Signers:          []uint64{101, 102, 103, 104, 105, 106},
		Quorum:           committee.Quorum,
	}
	if !committee.ValidCertificate(cert) {
		t.Fatal("valid target ConfigID must not be confused with committee version")
	}
	cert.Signers = cert.Signers[:5]
	if committee.ValidCertificate(cert) {
		t.Fatal("five attestations must not satisfy the n=8,f=2 quorum")
	}
	cert.Signers = []uint64{101, 102, 103, 104, 105, 106}
	cert.Quorum = 5
	if committee.ValidCertificate(cert) {
		t.Fatal("certificate-supplied quorum must not weaken committee quorum")
	}

	log := NewLogWithCommitteeConfig(committee)
	entry := Entry{Height: 1, Type: EntryMembership, Payload: []byte("membership"), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(entry)
	for _, id := range cert.Signers {
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: id, Signature: defaultSignFunc(id)(digest)})
	}
	if err := log.Publish(entry); err != nil {
		t.Fatalf("six committee attestations should satisfy the log quorum: %v", err)
	}
	if log.Quorum() != 6 {
		t.Fatalf("log lost explicit committee quorum: %d", log.Quorum())
	}
}

func TestGBCLogExportsIdentityBoundCommitCertificate(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{101, 102, 103, 104}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	log := NewLogWithCommitteeConfig(committee)
	entry := Entry{Height: 1, Type: EntryMembership, Payload: []byte("target-77"), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(entry)
	commitDigest := commitDigestForEntry(entry)
	for _, id := range []uint64{101, 102, 103} {
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: id, Phase: AttestationPrepare, Signature: defaultSignFunc(id)(digest)})
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{SignerID: id, Phase: AttestationCommit, Signature: defaultSignFunc(id)(commitDigest)})
	}
	if err := log.Publish(entry); err != nil {
		t.Fatalf("publish: %v", err)
	}
	cert, err := log.CommitCertificate(1, 77)
	if err != nil {
		t.Fatalf("commit certificate: %v", err)
	}
	if cert.CommitteeVersion != committee.Version || cert.ConfigID != 77 || cert.MetadataHeight != 1 || cert.Lane != GBCLane || cert.Quorum != committee.Quorum {
		t.Fatalf("certificate did not preserve separate namespaces: %+v", cert)
	}
	if len(cert.Signers) != committee.Quorum {
		t.Fatalf("certificate lost signer identity: %+v", cert)
	}
	if len(cert.Signatures) != committee.Quorum {
		t.Fatalf("certificate lost signer signatures: %+v", cert)
	}
	payloadDigest := sha256.Sum256(entry.Payload)
	if !bytes.Equal(cert.PayloadDigest, payloadDigest[:]) {
		t.Fatalf("certificate did not bind the committed metadata payload: got=%x want=%x", cert.PayloadDigest, payloadDigest)
	}
	if cert.MetadataView != entry.View || cert.EntryType != string(entry.Type) || !bytes.Equal(cert.Payload, entry.Payload) {
		t.Fatalf("certificate omitted the signed entry preimage: %+v", cert)
	}
}

func TestProductionCommitteeRechecksCommitSignatures(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{101, 102, 103, 104}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	privateKeys := make(map[uint64]ed25519.PrivateKey, len(committee.MemberIDs))
	publicKeys := make(map[uint64][]byte, len(committee.MemberIDs))
	for _, id := range committee.MemberIDs {
		var seed [ed25519.SeedSize]byte
		seed[0] = byte(id)
		privateKey := ed25519.NewKeyFromSeed(seed[:])
		privateKeys[id] = privateKey
		publicKeys[id] = append([]byte(nil), privateKey.Public().(ed25519.PublicKey)...)
	}
	if err := committee.SetPublicKeys(publicKeys); err != nil {
		t.Fatalf("bind committee public keys: %v", err)
	}
	log := NewLogWithCommitteeConfig(committee)
	log.SetVerifier(func(signerID uint64, _ AttestationPhase, digest [32]byte, sig []byte) bool {
		pub, ok := publicKeys[signerID]
		return ok && ed25519.Verify(ed25519.PublicKey(pub), digest[:], sig)
	})
	entry := Entry{Height: 1, Type: EntryMembership, Payload: []byte("target-77"), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(entry)
	commitDigest := commitDigestForEntry(entry)
	for _, id := range []uint64{101, 102, 103} {
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: id, Phase: AttestationPrepare, Signature: ed25519.Sign(privateKeys[id], digest[:])})
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{SignerID: id, Phase: AttestationCommit, Signature: ed25519.Sign(privateKeys[id], commitDigest[:])})
	}
	if err := log.Publish(entry); err != nil {
		t.Fatalf("publish signed entry: %v", err)
	}
	cert, err := log.CommitCertificate(1, 77)
	if err != nil {
		t.Fatalf("commit certificate: %v", err)
	}
	if !committee.ValidCertificate(cert) {
		t.Fatal("production committee rejected its own signed certificate")
	}
	relabelled := cert
	relabelled.EntryType = string(EntryCheckpoint)
	if committee.ValidCertificate(relabelled) {
		t.Fatal("valid membership signatures were accepted after relabelling the entry type")
	}
	relabelled = cert
	relabelled.Payload = []byte("different-membership")
	relabelledPayloadDigest := sha256.Sum256(relabelled.Payload)
	relabelled.PayloadDigest = relabelledPayloadDigest[:]
	if committee.ValidCertificate(relabelled) {
		t.Fatal("valid membership signatures were accepted after replacing the payload and detached digest")
	}
	cert.Signatures[101][0] ^= 0xFF
	if committee.ValidCertificate(cert) {
		t.Fatal("forged commit-certificate signature was accepted at activation boundary")
	}
}

func TestCommitteeBoundLogRejectsWrongVersionAndLane(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{101, 102, 103, 104}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	log := NewLogWithCommitteeConfig(committee)
	wrongVersion := Entry{Height: 1, Type: EntryMembership, Payload: []byte("wrong-version"), CommitteeVersion: committee.Version + 1, Lane: GBCLane}
	if err := log.Publish(wrongVersion); err == nil {
		t.Fatal("committee-bound log accepted an entry from another committee version")
	}
	wrongLane := Entry{Height: 1, Type: EntryMembership, Payload: []byte("wrong-lane"), CommitteeVersion: committee.Version, Lane: 0}
	if err := log.Publish(wrongLane); err == nil {
		t.Fatal("committee-bound log accepted a data-plane lane entry")
	}
}

func TestGBCViewChangeRejectsInvalidMembersConfigLaneAndSignature(t *testing.T) {
	cfg, err := NewGenesisCommitteeConfig([]uint64{101, 102, 103, 104, 105, 106, 107}, 2)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	const metadataHeight uint64 = 4
	vcm := NewCommitteeViewChangeManager(101, cfg, time.Second, func() uint64 { return metadataHeight }, func(tv *types.TimeoutVote) bool {
		return len(tv.Signature) == 1 && tv.Signature[0] == byte(tv.VoterID)
	})
	for _, id := range []uint64{101, 102, 103, 104, 105} {
		if tc := vcm.HandleTimeoutVote(&types.TimeoutVote{MetadataHeight: metadataHeight, View: 9, Epoch: 1, ConfigID: cfg.Version, Lane: GBCLane, VoterID: id, Signature: []byte{byte(id)}}); id != 105 && tc != nil {
			t.Fatal("timeout certificate formed before committee quorum")
		} else if id == 105 && tc == nil {
			t.Fatal("valid GBC timeout votes did not form a certificate")
		}
	}
	if vcm.HandleTimeoutVote(&types.TimeoutVote{MetadataHeight: metadataHeight, View: 10, Epoch: 1, ConfigID: cfg.Version, Lane: GBCLane, VoterID: 999, Signature: []byte{0xE7}}) != nil {
		t.Fatal("unknown committee member must not contribute to a GBC TC")
	}
	if vcm.HandleTimeoutVote(&types.TimeoutVote{MetadataHeight: metadataHeight, View: 11, Epoch: 1, ConfigID: cfg.Version + 1, Lane: GBCLane, VoterID: 101, Signature: []byte{101}}) != nil {
		t.Fatal("cross-version timeout vote must be rejected")
	}
	if vcm.HandleTimeoutVote(&types.TimeoutVote{MetadataHeight: metadataHeight, View: 12, Epoch: 1, ConfigID: cfg.Version, Lane: 0, VoterID: 101, Signature: []byte{101}}) != nil {
		t.Fatal("data-plane lane timeout vote must not be accepted by GBC")
	}
	if vcm.HandleTimeoutVote(&types.TimeoutVote{MetadataHeight: metadataHeight, View: 13, Epoch: 1, ConfigID: cfg.Version, Lane: GBCLane, VoterID: 101, Signature: []byte("forged")}) != nil {
		t.Fatal("forged timeout signature must be rejected")
	}
	tc := &types.TimeoutCertificate{
		MetadataHeight: metadataHeight,
		View:           9,
		Epoch:          1,
		ConfigID:       cfg.Version,
		Lane:           GBCLane,
		Signatures:     map[uint64][]byte{101: {101}, 102: {102}, 103: {103}, 104: {104}, 105: {105}},
		TimeoutVotes:   map[uint64]types.TimeoutVote{},
	}
	for id, sig := range tc.Signatures {
		tc.TimeoutVotes[id] = types.TimeoutVote{MetadataHeight: tc.MetadataHeight, View: tc.View, Epoch: tc.Epoch, ConfigID: tc.ConfigID, Lane: tc.Lane, VoterID: id, Signature: sig}
	}
	tc.NumVoters = len(tc.Signatures)
	if !vcm.AcceptNewView(tc, 10) {
		t.Fatal("a valid timeout certificate should authorize the next GBC view")
	}
	tc.Signatures[105] = []byte("forged")
	if vcm.AcceptNewView(tc, 10) {
		t.Fatal("a forged timeout signature must not authorize a GBC new view")
	}
}

func TestGBCViewChangeRejectsMixedMetadataHeights(t *testing.T) {
	cfg, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	const currentHeight uint64 = 6
	vcm := NewCommitteeViewChangeManager(0, cfg, time.Second, func() uint64 { return currentHeight }, func(tv *types.TimeoutVote) bool {
		return bytes.Equal(tv.Signature, testTimeoutSignature(tv))
	})
	vote := func(voterID, height uint64) *types.TimeoutVote {
		tv := &types.TimeoutVote{MetadataHeight: height, View: 2, Epoch: 9, ConfigID: cfg.Version, Lane: GBCLane, VoterID: voterID}
		tv.Signature = testTimeoutSignature(tv)
		return tv
	}
	if vcm.HandleTimeoutVote(vote(0, currentHeight)) != nil || vcm.HandleTimeoutVote(vote(1, currentHeight)) != nil {
		t.Fatal("timeout certificate formed before quorum")
	}
	if vcm.HandleTimeoutVote(vote(2, currentHeight-1)) != nil {
		t.Fatal("previous-height timeout vote contributed to current-height TC")
	}
	tc := vcm.HandleTimeoutVote(vote(2, currentHeight))
	if tc == nil || tc.MetadataHeight != currentHeight {
		t.Fatalf("same-height votes did not form a height-bound TC: %+v", tc)
	}
}

func TestGBCLocalFallbackCannotAuthorizeMetadataActivation(t *testing.T) {
	if MetadataActivationAllowed(MetadataSourceLocalFallback, nil) {
		t.Fatal("local GBC fallback must not authorize safety-critical activation")
	}
	committee, err := NewGenesisCommitteeConfig([]uint64{101, 102, 103, 104}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	cert := &GBCCommitCertificate{CommitteeVersion: committee.Version, MetadataHeight: 4, ConfigID: 2, Lane: GBCLane, Digest: []byte("d"), Signers: []uint64{101, 102, 103}, Quorum: committee.Quorum}
	if MetadataActivationAllowed(MetadataSourceCertifiedGBC, cert) {
		t.Fatal("a certified activation must bind to an explicit GBC committee")
	}
	cert.ConfigID = committee.Version
	if !MetadataActivationAllowed(MetadataSourceCertifiedGBC, cert, committee) {
		t.Fatal("a certified GBC metadata entry should authorize activation")
	}
	cert.Signers[0] = 999
	if MetadataActivationAllowed(MetadataSourceCertifiedGBC, cert, committee) {
		t.Fatal("a quorum count with an unknown signer must not authorize activation")
	}
}

func TestGBCLogRejectsAttestationFromOutsideCommittee(t *testing.T) {
	log := NewLogWithCommittee(4, []uint64{101, 102, 103, 104})
	entry := Entry{Height: 1, Type: EntryMembership, Payload: []byte("membership")}
	digest := digestForEntry(entry)
	entry.Attestations = []Attestation{{SignerID: 999, Signature: defaultSignFunc(999)(digest)}}
	if err := log.Publish(entry); err == nil {
		t.Fatal("an attestation from outside the independent GBC committee must be rejected")
	}
}

func TestGBCNodeRejectsWrongCommitteeLane(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transports := NewChannelTransportSet(4, 16)
	node := NewNode(NodeConfig{NodeID: 0, Committee: &committee}, transports[0])
	entry := Entry{Height: 1, Type: EntryMembership, Payload: []byte("wrong-lane")}
	digest := EntryDigest(entry.Height, entry.Type, entry.Payload)
	entry.Attestations = []Attestation{{SignerID: 1, Signature: pseudoSignature(1, digest)}}
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: entry}))
	if node.Height() != 1 {
		t.Fatal("a data-plane-lane entry must not enter a certified GBC log")
	}
}

func TestGBCNodeUsesCanonicalIdentityForProposerSelection(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{11, 23, 41, 59}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transports := NewChannelTransportSet(len(committee.MemberIDs), 16)
	// Height 1 maps to MemberIDs[1] under the canonical round-robin rule.
	node := NewNode(NodeConfig{NodeID: 23, Committee: &committee}, transports[1])
	if !node.IsProposer() {
		t.Fatal("canonical committee member 23 should propose height 1")
	}
	wrong := NewNode(NodeConfig{NodeID: 1, Committee: &committee}, transports[0])
	if wrong.IsProposer() {
		t.Fatal("raw height modulo must not treat non-member identity 1 as proposer")
	}
}

func TestByzantineProposerTimeoutAndNewViewAllowsSuccessorProposal(t *testing.T) {
	cfg, err := NewGenesisCommitteeConfig([]uint64{101, 102, 103, 104, 105, 106, 107}, 2)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}

	// The designated proposer is silent.  Correct committee members time out
	// and form a certificate at the configured n-f quorum.
	const metadataHeight uint64 = 1
	vcm := NewCommitteeViewChangeManager(101, cfg, time.Second, func() uint64 { return metadataHeight }, func(tv *types.TimeoutVote) bool {
		return len(tv.Signature) == 1 && tv.Signature[0] == byte(tv.VoterID)
	})
	var tc *types.TimeoutCertificate
	for _, id := range []uint64{101, 102, 103, 104, 105} {
		tc = vcm.HandleTimeoutVote(&types.TimeoutVote{
			MetadataHeight: metadataHeight,
			View:           7,
			Epoch:          3,
			ConfigID:       cfg.Version,
			Lane:           GBCLane,
			VoterID:        id,
			Signature:      []byte{byte(id)},
		})
	}
	if tc == nil {
		t.Fatal("silent Byzantine proposer did not lead to a GBC timeout certificate")
	}
	if !vcm.AcceptNewView(tc, 8) {
		t.Fatal("valid GBC timeout certificate did not authorize the next view")
	}

	// Under the canonical committee order, member 102 is the next proposer at
	// height 1.  Once the new view is accepted, it can continue proposing.
	transports := NewChannelTransportSet(len(cfg.MemberIDs), 16)
	successor := NewNode(NodeConfig{NodeID: 102, Committee: &cfg}, transports[1])
	height, err := successor.Propose(EntryPolicyUpdate, []byte("after-timeout"))
	if err != nil {
		t.Fatalf("successor proposer could not continue after NewView: %v", err)
	}
	if height != 1 {
		t.Fatalf("unexpected successor proposal height: %d", height)
	}
}

func TestNonCommitteeObserverIsReadOnlyAndCanCatchUp(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transports := NewChannelTransportSet(5, 128)
	nodes := make([]*Node, 5)
	for i := 0; i < 4; i++ {
		nodes[i] = NewNode(NodeConfig{NodeID: uint64(i), Committee: &committee}, transports[i])
		nodes[i].Start()
	}
	// Node 4 is outside Γ and must be a read-only observer.
	nodes[4] = NewNode(NodeConfig{NodeID: 4, Observer: true, Committee: &committee}, transports[4])
	nodes[4].Start()
	defer func() {
		for _, node := range nodes {
			node.Stop()
		}
	}()
	if nodes[4].IsCommitteeMember() {
		t.Fatal("observer was treated as a voting committee member")
	}
	if _, err := nodes[4].Propose(EntryPolicyUpdate, []byte("observer-must-not-propose")); !IsNotProposer(err) {
		t.Fatalf("observer proposal should be rejected as non-proposer, got %v", err)
	}
	if _, err := nodes[1].Propose(EntryPolicyUpdate, []byte("observer-catch-up")); err != nil {
		t.Fatalf("committee proposer failed: %v", err)
	}
	if ok := waitFor(t, 2*time.Second, func() bool { return nodes[4].Height() >= 2 }); !ok {
		t.Fatalf("observer did not catch up to the committed GBC entry; height=%d", nodes[4].Height())
	}
}

func TestObserverCannotVoteEvenIfMisconfiguredWithCommitteeIdentity(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transport := NewChannelTransportSet(1, 8)[0]
	observer := NewNode(NodeConfig{NodeID: 1, Observer: true, Committee: &committee}, transport)
	if observer.IsCommitteeMember() {
		t.Fatal("observer flag must remove voting authority even for a duplicated identity")
	}
	if _, err := observer.Propose(EntryPolicyUpdate, []byte("must-not-sign")); !IsNotProposer(err) {
		t.Fatalf("misconfigured observer proposal was not rejected at the authority boundary: %v", err)
	}
}

func TestProductionCommitteeRotationInstallsOnMembersAndObserversAndRestores(t *testing.T) {
	const totalNodes = 5
	publicKeys := make(map[uint64]ed25519.PublicKey, totalNodes)
	privateKeys := make(map[uint64]ed25519.PrivateKey, totalNodes)
	for id := uint64(0); id < totalNodes; id++ {
		publicKey, privateKey, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatalf("generate key %d: %v", id, err)
		}
		publicKeys[id] = publicKey
		privateKeys[id] = privateKey
	}
	oldCommittee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("old committee: %v", err)
	}
	oldKeyBytes := make(map[uint64][]byte, 4)
	for _, id := range oldCommittee.MemberIDs {
		oldKeyBytes[id] = append([]byte(nil), publicKeys[id]...)
	}
	if err := oldCommittee.SetPublicKeys(oldKeyBytes); err != nil {
		t.Fatalf("bind old keys: %v", err)
	}

	transports := NewChannelTransportSet(totalNodes, 256)
	stores := make([]*MemoryNodeStateStore, totalNodes)
	nodes := make([]*Node, totalNodes)
	for id := 0; id < totalNodes; id++ {
		stores[id] = NewMemoryNodeStateStore()
		node, err := NewNodeWithStateStore(NodeConfig{
			NodeID:     uint64(id),
			Observer:   id == 4,
			PrivateKey: privateKeys[uint64(id)],
			PublicKeys: map[uint64]ed25519.PublicKey{
				0: publicKeys[0], 1: publicKeys[1], 2: publicKeys[2], 3: publicKeys[3],
			},
			Committee: &oldCommittee,
			Epoch:     7,
		}, transports[id], stores[id])
		if err != nil {
			t.Fatalf("new node %d: %v", id, err)
		}
		nodes[id] = node
		nodes[id].Start()
	}
	defer func() {
		for _, node := range nodes {
			if node != nil {
				node.Stop()
			}
		}
	}()

	newIDs := []uint64{1, 2, 3, 4}
	newKeys := map[uint64]ed25519.PublicKey{
		1: publicKeys[1], 2: publicKeys[2], 3: publicKeys[3], 4: publicKeys[4],
	}
	if _, _, err := nodes[1].ProposeCommitteeRotation(newIDs, 1, newKeys, 2*time.Second); err != nil {
		t.Fatalf("propose certified committee rotation: %v", err)
	}
	if ok := waitFor(t, 2*time.Second, func() bool {
		for _, node := range nodes {
			committee, installed := node.CommitteeConfig()
			if !installed || committee.Version != oldCommittee.Version+1 || node.Height() != 2 {
				return false
			}
		}
		return true
	}); !ok {
		t.Fatal("not every replica installed the predecessor-certified successor committee")
	}
	if nodes[0].IsCommitteeMember() {
		t.Fatal("retired old committee member retained voting authority")
	}
	if !nodes[4].IsCommitteeMember() {
		t.Fatal("promoted observer did not acquire successor voting authority")
	}

	// Height 2 proposer under successor order is member 3.
	if _, err := nodes[3].Propose(EntryCheckpoint, []byte("after-rotation")); err != nil {
		t.Fatalf("successor committee could not propose: %v", err)
	}
	if ok := waitFor(t, 2*time.Second, func() bool {
		for _, node := range nodes {
			if node.Height() != 3 {
				return false
			}
		}
		return true
	}); !ok {
		t.Fatal("successor committee entry did not reach all replicas")
	}

	// Restart a promoted member from the original genesis input. The journal
	// must authenticate and replay the rotation chain before restoring height 3.
	nodes[4].Stop()
	nodes[4] = nil
	restartTransports := NewChannelTransportSet(totalNodes, 64)
	restarted, err := NewNodeWithStateStore(NodeConfig{
		NodeID:     4,
		Observer:   true,
		PrivateKey: privateKeys[4],
		PublicKeys: map[uint64]ed25519.PublicKey{
			0: publicKeys[0], 1: publicKeys[1], 2: publicKeys[2], 3: publicKeys[3],
		},
		Committee: &oldCommittee,
		Epoch:     7,
	}, restartTransports[4], stores[4])
	if err != nil {
		t.Fatalf("restore rotated node: %v", err)
	}
	defer restarted.Stop()
	restoredCommittee, installed := restarted.CommitteeConfig()
	if restarted.Height() != 3 || !installed || restoredCommittee.Version != oldCommittee.Version+1 || !restarted.IsCommitteeMember() {
		t.Fatalf("rotated state was not restored: height=%d committee=%+v member=%v", restarted.Height(), restoredCommittee, restarted.IsCommitteeMember())
	}
}
